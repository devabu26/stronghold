/*
 * Full-screen encrypted image viewer, adapted from Astro's gesture-based viewer.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import QtQuick 2.7
import Lomiri.Components 1.3

Item {
    id: root

    property bool opened: false
    property string imageDataUrl: ""
    property string fileName: ""

    signal closeRequested()

    function resetView() {
        imageTransform.scale = 1.0
        imageTransform.x = 0
        imageTransform.y = 0
    }

    onOpenedChanged: {
        if (!opened)
            resetView()
    }

    Rectangle {
        id: overlay
        anchors.fill: parent
        visible: root.opened
        color: "#E6101720"
        z: 1000

        PinchArea {
            id: pinchArea
            anchors.fill: parent
            pinch.minimumScale: 1.0
            pinch.maximumScale: 5.0
            pinch.dragAxis: Pinch.XAndYAxis

            onPinchUpdated: {
                var oldScale = imageTransform.scale
                var nextScale = Math.max(1.0, Math.min(
                    5.0, oldScale * pinch.scale / pinch.previousScale))
                if (nextScale <= 1.001) {
                    root.resetView()
                } else {
                    var ratio = nextScale / oldScale
                    imageTransform.x +=
                        (pinch.center.x - pinch.previousCenter.x) +
                        (1.0 - ratio) *
                        (pinch.previousCenter.x - imageTransform.x -
                         imageTransform.width / 2)
                    imageTransform.y +=
                        (pinch.center.y - pinch.previousCenter.y) +
                        (1.0 - ratio) *
                        (pinch.previousCenter.y - imageTransform.y -
                         imageTransform.height / 2)
                    imageTransform.scale = nextScale
                }
            }

            MouseArea {
                anchors.fill: parent
                z: 0
                onClicked: root.closeRequested()
            }

            Item {
                id: imageTransform
                width: pinchArea.width
                height: pinchArea.height
                transformOrigin: Item.Center
                scale: 1.0
                z: 1

                // AnimatedImage is specialised for animated GIFs. Using it
                // for every format prevents some still-image plugins (notably
                // WebP) from being displayed even though the backend decoded
                // and identified the image successfully.
                readonly property bool isGif:
                    root.imageDataUrl.indexOf("data:image/gif;") === 0
                readonly property real maxImageWidth:
                    Math.min(parent.width,
                             Math.max(parent.width * 2 / 3, units.gu(30)))
                readonly property real maxImageHeight:
                    Math.min(parent.height,
                             Math.max(parent.height * 2 / 3, units.gu(24)))

                Image {
                    id: stillImageContent
                    anchors.centerIn: parent
                    visible: !imageTransform.isGif
                    width: sourceSize.width > 0 && sourceSize.height > 0
                           ? Math.min(imageTransform.maxImageWidth,
                                      imageTransform.maxImageHeight *
                                      sourceSize.width / sourceSize.height)
                           : imageTransform.maxImageWidth
                    height: sourceSize.width > 0 && sourceSize.height > 0
                            ? Math.min(imageTransform.maxImageHeight,
                                       imageTransform.maxImageWidth *
                                       sourceSize.height / sourceSize.width)
                            : imageTransform.maxImageHeight
                    source: root.opened && !imageTransform.isGif
                            ? root.imageDataUrl : ""
                    cache: false
                    asynchronous: true
                    fillMode: Image.PreserveAspectFit
                }

                AnimatedImage {
                    id: animatedGifContent
                    anchors.centerIn: parent
                    visible: imageTransform.isGif
                    width: sourceSize.width > 0 && sourceSize.height > 0
                           ? Math.min(imageTransform.maxImageWidth,
                                      imageTransform.maxImageHeight *
                                      sourceSize.width / sourceSize.height)
                           : imageTransform.maxImageWidth
                    height: sourceSize.width > 0 && sourceSize.height > 0
                            ? Math.min(imageTransform.maxImageHeight,
                                       imageTransform.maxImageWidth *
                                       sourceSize.height / sourceSize.width)
                            : imageTransform.maxImageHeight
                    source: root.opened && imageTransform.isGif
                            ? root.imageDataUrl : ""
                    playing: root.opened &&
                             Qt.application.state === Qt.ApplicationActive
                    cache: false
                    asynchronous: true
                    fillMode: Image.PreserveAspectFit

                    // Repeat GIFs even if their embedded metadata specifies
                    // a finite number of loops (Qt 5 has no loops property).
                    onCurrentFrameChanged: {
                        if (playing && frameCount > 1 &&
                                currentFrame >= frameCount - 1)
                            currentFrame = 0
                    }
                }

                MouseArea {
                    anchors.fill: parent
                    z: 2
                    drag.target: imageTransform.scale > 1.01
                                 ? imageTransform : null
                    drag.axis: Drag.XAndYAxis
                    drag.minimumX: -imageTransform.width
                    drag.maximumX: imageTransform.width
                    drag.minimumY: -imageTransform.height
                    drag.maximumY: imageTransform.height

                    onDoubleClicked: {
                        if (imageTransform.scale > 1.0) {
                            root.resetView()
                        } else {
                            imageTransform.scale = 2.5
                        }
                    }
                }
            }
        }

        Label {
            anchors.top: parent.top
            anchors.left: parent.left
            anchors.right: closeButton.left
            anchors.margins: units.gu(2)
            text: root.fileName
            color: "white"
            elide: Text.ElideMiddle
            verticalAlignment: Text.AlignVCenter
            height: units.gu(6)
            z: 3
        }

        Rectangle {
            id: closeButton
            anchors.top: parent.top
            anchors.right: parent.right
            anchors.margins: units.gu(2)
            width: units.gu(6)
            height: units.gu(6)
            radius: width / 2
            color: "#BB263744"
            z: 4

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

        Label {
            anchors.bottom: parent.bottom
            anchors.horizontalCenter: parent.horizontalCenter
            anchors.bottomMargin: units.gu(3)
            text: i18n.tr("Pinch or double-tap to zoom · Drag to move")
            color: "#D0FFFFFF"
            fontSize: "small"
            z: 3
        }
    }
}
