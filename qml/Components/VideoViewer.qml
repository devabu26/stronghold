/*
 * Full-screen encrypted video player.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import QtQuick 2.7
import QtMultimedia 5.0
import Lomiri.Components 1.3

Item {
    id: root

    property bool opened: false
    property string fileName: ""
    // Controls reappear whenever a video is opened; tapping the picture toggles them.
    property bool controlsVisible: true
    // Playback position is sampled for the controls at 4 Hz instead of
    // rebuilding text and progress geometry for every decoded video frame.
    property int displayedPosition: 0
    property bool diagnosticsVisible: false
    property var diagnosticValues: VaultManager.playbackDiagnostics

    signal closeRequested()
    signal playbackSurfaceVisible()
    property bool playbackSurfaceReadyNotified: false

    // Track window attachment on the containing Qt Quick Item. The Qt 5
    // Multimedia 5.0 VideoOutput type does not expose onWindowChanged.
    onWindowChanged: {
        root.recordPlaybackSurfaceEvent("window")
        Qt.callLater(function() { root.notifyPlaybackSurfaceVisible() })
    }

    function notifyPlaybackSurfaceVisible() {
        if (!root.opened || root.playbackSurfaceReadyNotified ||
                !videoOutput.visible || videoOutput.width <= 0 ||
                videoOutput.height <= 0 || root.window === null)
            return
        root.playbackSurfaceReadyNotified = true
        root.playbackSurfaceVisible()
    }

    function recordPlaybackSurfaceEvent(event) {
        VaultManager.recordVideoSurfaceEvent("playback", event,
            videoOutput.visible, videoOutput.width, videoOutput.height,
            root.window !== null)
    }

    Timer {
        id: controlsPositionTimer
        interval: 250
        repeat: true
        running: root.opened && root.controlsVisible
        onTriggered: root.displayedPosition = VaultManager.playbackPlayer.position
    }

    // Hide playback controls after two seconds without interaction.
    // This timer never pauses playback; it only removes the overlay.
    Timer {
        id: controlsAutoHideTimer
        interval: 2000
        repeat: false
        running: root.opened && root.controlsVisible
        onTriggered: root.controlsVisible = false
    }

    Timer {
        id: diagnosticsRefreshTimer
        interval: 500
        repeat: true
        running: root.opened && root.diagnosticsVisible
        onTriggered: root.diagnosticValues = VaultManager.playbackDiagnostics
    }

    function formatTime(milliseconds) {
        var seconds = Math.floor(Math.max(0, milliseconds) / 1000)
        var minutes = Math.floor(seconds / 60)
        seconds = seconds % 60
        var hours = Math.floor(minutes / 60)
        minutes = minutes % 60
        var pad = function(value) { return value < 10 ? "0" + value : value }
        return hours > 0
                ? hours + ":" + pad(minutes) + ":" + pad(seconds)
                : minutes + ":" + pad(seconds)
    }

    onOpenedChanged: {
        if (opened) {
            controlsVisible = true
            displayedPosition = VaultManager.playbackPlayer.position
            playbackSurfaceReadyNotified = false
            Qt.callLater(function() { root.notifyPlaybackSurfaceVisible() })
        } else {
            playbackSurfaceReadyNotified = false
            diagnosticsVisible = false
            VaultManager.setPlaybackDiagnosticsEnabled(false)
        }
        console.log("Stronghold video UI: viewer opened =", opened,
                    "output visible =", videoOutput.visible,
                    "output size =", videoOutput.width, "x", videoOutput.height)
        if (!opened)
            VaultManager.stopVideoPlayback()
    }

    // A dedicated viewport makes the video drawing area explicit. Keep the
    // VideoOutput attached while the viewer is closed so MediaHub has a
    // surface ready when playback starts; show the black backing only while
    // the viewer is open.
    Item {
        id: videoViewport
        anchors.fill: parent
        z: 0

        Rectangle {
            anchors.fill: parent
            color: "black"
            visible: root.opened
        }

        VideoOutput {
            id: videoOutput
            anchors.fill: parent
            source: VaultManager.playbackVideoSource
            fillMode: VideoOutput.PreserveAspectFit
            // Prefer the cheaper nearest-neighbour sampling path on the
            // phone GPU. This is a reversible rendering experiment: it avoids
            // per-pixel linear filtering when the portrait video is enlarged.
            // Re-enable smooth filtering if the sharper-but-pixelated result
            // is more distracting than any reduction in frame-time pressure.
            smooth: false
            // Keep the VideoOutput object and media source attached while the
            // viewer is closed, but do not submit its video content to the
            // scene graph until playback is actually visible. This avoids
            // unnecessary video composition behind the vault UI.
            visible: root.opened
            Component.onCompleted: console.log(
                "Stronghold video UI: VideoOutput created; source =", source,
                "visible =", visible, "size =", width, "x", height)
            onVisibleChanged: {
                root.recordPlaybackSurfaceEvent("visible")
                if (visible)
                    Qt.callLater(function() { root.notifyPlaybackSurfaceVisible() })
                console.log("Stronghold video UI: VideoOutput visible =", visible)
            }
            onSourceChanged: {
                root.recordPlaybackSurfaceEvent("source")
                console.log("Stronghold video UI: VideoOutput source changed; source =", source)
            }
            onWidthChanged: {
                root.recordPlaybackSurfaceEvent("width")
                Qt.callLater(function() { root.notifyPlaybackSurfaceVisible() })
            }
            onHeightChanged: {
                root.recordPlaybackSurfaceEvent("height")
                Qt.callLater(function() { root.notifyPlaybackSurfaceVisible() })
            }
        }

        // This hit area sits above the video but below the control layer.
        // Tapping the picture toggles the controls without intercepting buttons.
        MouseArea {
            anchors.fill: parent
            z: 1
            // VideoViewer remains instantiated while the main screen is shown.
            // Disable this full-viewport hit area when the viewer is closed so
            // it cannot intercept touches intended for the rest of the app.
            enabled: root.opened
            // With controls hidden, a tap reveals them without changing
            // playback. With controls visible, a tap toggles pause/resume.
            // The controls then auto-hide after two seconds.
            onClicked: {
                if (!root.controlsVisible) {
                    root.controlsVisible = true
                    controlsAutoHideTimer.restart()
                } else {
                    VaultManager.toggleVideoPlayback()
                    controlsAutoHideTimer.restart()
                }
            }
            onDoubleClicked: root.closeRequested()
        }

        // Keep the video viewport free of diagnostic graphics. Even a
        // transparent full-screen item adds another scene-graph node over
        // the video and can complicate presentation on mobile GPUs.
    }

    // Persistent, non-blocking notice that this session is using the HTTP
    // compatibility transport instead of the direct authenticated QIODevice.
    Rectangle {
        anchors.top: parent.top
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.topMargin: units.gu(10)
        z: 2
        visible: root.opened && VaultManager.playbackUsingHttpFallback
        width: fallbackLabel.implicitWidth + units.gu(4)
        height: units.gu(4)
        radius: units.gu(0.8)
        color: "#8A4B12"

        Label {
            id: fallbackLabel
            anchors.centerIn: parent
            text: "Compatibility mode · HTTP streaming"
            color: "white"
            fontSize: "small"
        }
    }

    // Compact diagnostic overlay; frame probing is enabled only while this
    // panel is open, so normal playback remains on the uninstrumented path.
    Rectangle {
        id: diagnosticsPanel
        anchors.left: parent.left
        anchors.top: parent.top
        anchors.topMargin: units.gu(16)
        anchors.leftMargin: units.gu(2)
        z: 3
        visible: root.opened && root.diagnosticsVisible
        width: Math.min(parent.width - units.gu(4), units.gu(42))
        height: Math.min(units.gu(25), parent.height - units.gu(20))
        radius: units.gu(1)
        color: "#E6101820"
        border.color: "#668AABB8"
        clip: true

        Column {
            anchors.fill: parent
            anchors.margins: units.gu(2)
            spacing: units.gu(0.7)

            Row {
                id: diagnosticsHeader
                width: parent.width
                height: units.gu(3)
                Label {
                    width: parent.width - units.gu(4)
                    text: "Playback diagnostics"
                    color: "white"
                    font.bold: true
                    verticalAlignment: Text.AlignVCenter
                }
                Label {
                    text: "×"
                    color: "white"
                    fontSize: "large"
                    MouseArea {
                        anchors.fill: parent
                        onClicked: {
                            root.diagnosticsVisible = false
                            VaultManager.setPlaybackDiagnosticsEnabled(false)
                        }
                    }
                }
            }

            Flickable {
                id: diagnosticsScroll
                width: parent.width
                height: Math.max(0, parent.height - diagnosticsHeader.height - units.gu(0.7))
                contentWidth: width
                contentHeight: diagnosticsRows.implicitHeight
                clip: true
                flickableDirection: Flickable.VerticalFlick
                boundsBehavior: Flickable.StopAtBounds

                Column {
                    id: diagnosticsRows
                    width: diagnosticsScroll.width
                    spacing: units.gu(0.7)

                    Label { text: "Source: " + (root.diagnosticValues.transport || "—"); color: "white"; fontSize: "small" }
                    Label { text: "Backend buffer: " + (root.diagnosticValues.backendBufferPercent >= 0 ? root.diagnosticValues.backendBufferPercent + "%" : "not reported"); color: "white"; fontSize: "small" }
                    Label { text: "HTTP plaintext cached: " + (root.diagnosticValues.readAheadMetricsAvailable ? Math.round(root.diagnosticValues.readAheadBytes / 1024) + " KiB total" : "not applicable for QIODevice"); color: "white"; fontSize: "small" }
                    Label { text: "HTTP contiguous ready: " + (root.diagnosticValues.readAheadMetricsAvailable ? Math.round(root.diagnosticValues.readAheadContiguousBytes / 1024) + " KiB immediately drainable" : "not applicable"); color: "white"; fontSize: "small" }
                    Label { text: "Decrypting / ready ranges: " + (root.diagnosticValues.readAheadMetricsAvailable ? root.diagnosticValues.readAheadPendingRecords + " / " + root.diagnosticValues.readAheadReadyRecords : "not applicable"); color: "white"; fontSize: "small" }
                    Label { text: "Transport read-ahead target: " + (root.diagnosticValues.readAheadMetricsAvailable ? Math.round(root.diagnosticValues.readAheadTargetBytes / 1024) + " KiB (not decoder buffer)" : "not applicable"); color: "white"; fontSize: "small" }
                    Label { text: "HTTP socket queue: " + (root.diagnosticValues.readAheadMetricsAvailable ? Math.round(root.diagnosticValues.httpSocketQueuedBytes / 1024) + " KiB (not media consumption)" : "not applicable"); color: "white"; fontSize: "small" }
                    Label { text: "QIODevice cache hits / misses: " + (root.diagnosticValues.deviceCacheHits || 0) + " / " + (root.diagnosticValues.deviceCacheMisses || 0); color: "white"; fontSize: "small" }
                    Label { text: "QIODevice read calls / data: " + (root.diagnosticValues.deviceReadCalls || 0) + " / " + Math.round((root.diagnosticValues.deviceBytesServed || 0) / 1048576) + " MiB"; color: "white"; fontSize: "small" }
                    Label { text: "Background decrypts: " + (root.diagnosticValues.devicePrefetchRecords || 0) + "; total/max: " + (root.diagnosticValues.deviceDecryptTotalMs || 0) + " / " + (root.diagnosticValues.deviceDecryptMaximumMs || 0) + " ms"; color: "white"; fontSize: "small" }
                    Label { text: "Read-ahead wait total/max: " + (root.diagnosticValues.devicePrefetchWaitTotalMs || 0) + " / " + (root.diagnosticValues.devicePrefetchWaitMaximumMs || 0) + " ms"; color: "white"; fontSize: "small" }
                    Label { text: "Adaptive read-ahead depth: " + (root.diagnosticValues.adaptivePrefetchDepth || 0) + " records"; color: "white"; fontSize: "small" }
                    Label { text: "Last seek distance / interval: " + ((root.diagnosticValues.lastSeekDistanceBytes || 0) / 1048576).toFixed(1) + " MiB / " + (root.diagnosticValues.lastSeekIntervalMs < 0 ? "first" : root.diagnosticValues.lastSeekIntervalMs + " ms"); color: "white"; fontSize: "small" }
                    Label { text: "Decoded frames: " + (root.diagnosticValues.frameRate || 0) + " FPS"; color: "white"; fontSize: "small" }
                    Label { text: "Scene swaps (render-thread): " + (root.diagnosticValues.presentationRate || 0) + " FPS"; color: "white"; fontSize: "small" }
                    Label { text: "Scene-swap gap avg/max: " + (root.diagnosticValues.presentationGapAverageMs || 0) + " / " + (root.diagnosticValues.presentationGapMaximumMs || 0) + " ms"; color: "white"; fontSize: "small" }
                    Label { text: "Decoded PTS advances / repeats at swap: " + (root.diagnosticValues.presentationPtsAdvanceCount || 0) + " / " + (root.diagnosticValues.presentationPtsRepeatCount || 0); color: "white"; fontSize: "small" }
                    Label { text: "Latest decoded PTS at swap: " + (root.diagnosticValues.presentationLastPtsAtSwapUs < 0 ? "—" : root.diagnosticValues.presentationLastPtsAtSwapUs + " µs"); color: "white"; fontSize: "small" }
                    Label { text: "PTS reverse/reset at swap: " + (root.diagnosticValues.presentationPtsReverseCount || 0); color: "white"; fontSize: "small" }
                    Label { text: "Surface transitions: " + (root.diagnosticValues.surfaceTransitionCount || 0) + "; last " + (root.diagnosticValues.surfaceLastTransition || "—"); color: "white"; fontSize: "small"; wrapMode: Text.Wrap }
                    Label { text: "Last surface event age / size: " + (root.diagnosticValues.surfaceLastTransitionAgeMs < 0 ? "—" : root.diagnosticValues.surfaceLastTransitionAgeMs + " ms") + " / " + (root.diagnosticValues.surfaceLastSize || "—"); color: "white"; fontSize: "small" }
                    Label { text: "Frame arrival gap avg/max: " + (root.diagnosticValues.arrivalGapAverageMs || 0) + " / " + (root.diagnosticValues.arrivalGapMaximumMs || 0) + " ms"; color: "white"; fontSize: "small" }
                    Label { text: "PTS gap avg/max: " + (root.diagnosticValues.ptsGapAverageUs || 0) + " / " + (root.diagnosticValues.ptsGapMaximumUs || 0) + " µs"; color: "white"; fontSize: "small" }
                    Label { text: "PTS discontinuities: " + (root.diagnosticValues.ptsDiscontinuities || 0); color: "white"; fontSize: "small" }
                    Label { text: "Frame size: " + (root.diagnosticValues.frameWidth || 0) + " × " + (root.diagnosticValues.frameHeight || 0); color: "white"; fontSize: "small" }
                    Label { text: "Frame handle / pixel format: " + (root.diagnosticValues.frameHandleType === undefined ? "—" : root.diagnosticValues.frameHandleType) + " / " + (root.diagnosticValues.framePixelFormat === undefined ? "—" : root.diagnosticValues.framePixelFormat); color: "white"; fontSize: "small" }
                    Label { text: "Player state/status: " + (root.diagnosticValues.playerState || 0) + " / " + (root.diagnosticValues.mediaStatus || 0); color: "white"; fontSize: "small" }
                }
            }
        }
    }

    // Create the controls only while they are actually needed. In particular,
    // the seek bar and time label bind to the frequently changing playback
    // position; unloading this layer while hidden prevents those bindings from
    // driving layout and scene-graph work during video playback.
    Loader {
        id: controlsLoader
        anchors.fill: parent
        z: 1
        active: root.opened && root.controlsVisible
        sourceComponent: controlsComponent
    }

    Component {
        id: controlsComponent

        Item {
            anchors.fill: parent

            Rectangle {
                anchors.top: parent.top
                anchors.left: parent.left
                anchors.right: closeButton.left
                anchors.margins: units.gu(2)
                height: units.gu(6)
                color: "#101820"
                radius: units.gu(1)

                Label {
                    anchors.fill: parent
                    anchors.leftMargin: units.gu(2)
                    anchors.rightMargin: units.gu(1)
                    verticalAlignment: Text.AlignVCenter
                    text: root.fileName
                    color: "white"
                    elide: Text.ElideMiddle
                }
            }

            Rectangle {
                id: diagnosticsButton
                anchors.top: parent.top
                anchors.right: closeButton.left
                anchors.topMargin: units.gu(2)
                anchors.rightMargin: units.gu(1)
                width: units.gu(6)
                height: units.gu(6)
                radius: width / 2
                color: root.diagnosticsVisible ? "#2878A8" : "#263744"
                z: 3
                Label {
                    anchors.centerIn: parent
                    text: "i"
                    color: "white"
                    font.bold: true
                    fontSize: "large"
                }
                MouseArea {
                    anchors.fill: parent
                    onClicked: {
                        root.diagnosticsVisible = !root.diagnosticsVisible
                        VaultManager.setPlaybackDiagnosticsEnabled(root.diagnosticsVisible)
                        controlsAutoHideTimer.restart()
                    }
                }
            }

            Rectangle {
                id: closeButton
                anchors.top: parent.top
                anchors.right: parent.right
                anchors.margins: units.gu(2)
                width: units.gu(6)
                height: units.gu(6)
                radius: width / 2
                color: "#263744"
                z: 3

                Label {
                    anchors.centerIn: parent
                    text: "×"
                    color: "white"
                    fontSize: "x-large"
                }
                MouseArea {
                    anchors.fill: parent
                    onClicked: root.closeRequested()
                }
            }

            Rectangle {
                id: controls
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.bottom: parent.bottom
                height: units.gu(15)
                color: "#101820"

                Column {
                    anchors.fill: parent
                    anchors.margins: units.gu(2)
                    spacing: units.gu(1)

                    // Keep a generous touch target around the thin seek track.
                    Item {
                        width: parent.width
                        height: units.gu(6)

                        Rectangle {
                            anchors.verticalCenter: parent.verticalCenter
                            width: parent.width
                            height: units.gu(0.5)
                            radius: height / 2
                            color: "#667F8C99"
                        }
                        Rectangle {
                            anchors.verticalCenter: parent.verticalCenter
                            width: VaultManager.playbackPlayer.duration > 0
                                   ? parent.width * Math.min(1,
                                       root.displayedPosition /
                                       VaultManager.playbackPlayer.duration) : 0
                            height: units.gu(0.5)
                            radius: height / 2
                            color: "#36A8FF"
                        }
                        MouseArea {
                            anchors.fill: parent
                            onClicked: {
                                var duration = VaultManager.playbackPlayer.duration
                                if (duration > 0) {
                                    var target = duration *
                                        Math.max(0, Math.min(1, mouse.x / width))
                                    console.log("Stronghold video UI: seek bar clicked",
                                                "x =", mouse.x, "width =", width,
                                                "duration =", duration,
                                                "target =", Math.round(target))
                                    VaultManager.seekVideoPlayback(Math.round(target))
                                    controlsAutoHideTimer.restart()
                                } else {
                                    console.log("Stronghold video UI: seek ignored; duration is",
                                                duration)
                                }
                            }
                        }
                    }

                    Row {
                        width: parent.width
                        height: units.gu(6)
                        spacing: units.gu(2)

                        // Keep the complete pause/play target inside the
                        // viewport's safe area, nudged slightly up and right.
                        Item {
                            width: units.gu(8)
                            height: units.gu(6)

                            Rectangle {
                                x: units.gu(1)
                                y: -units.gu(0.5)
                                width: units.gu(7)
                                height: units.gu(6)
                                radius: units.gu(1)
                                color: "#4B6172"
                                Label {
                                    anchors.centerIn: parent
                                    text: VaultManager.playbackPlayer.state === 1
                                          ? "Ⅱ" : "▶"
                                    color: "white"
                                    fontSize: "large"
                                }
                                MouseArea {
                                    anchors.fill: parent
                                    onClicked: {
                                        if (VaultManager.playbackPlayer.position >=
                                                VaultManager.playbackPlayer.duration &&
                                                VaultManager.playbackPlayer.duration > 0)
                                            VaultManager.seekVideoPlayback(0)
                                        VaultManager.toggleVideoPlayback()
                                        controlsAutoHideTimer.restart()
                                    }
                                }
                            }
                        }

                        Label {
                            anchors.verticalCenter: parent.verticalCenter
                            width: parent.width - units.gu(10)
                            text: root.formatTime(root.displayedPosition)
                                  + " / " +
                                  root.formatTime(VaultManager.playbackPlayer.duration)
                            color: "white"
                            fontSize: "small"
                            elide: Text.ElideRight
                        }
                    }
                }
            }
        }
    }
}
