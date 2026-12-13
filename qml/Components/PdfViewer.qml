/*
 * In-app PDF page reader.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import QtQuick 2.7
import Lomiri.Components 1.3

Item {
    id: root

    property bool opened: false
    property string fileName: ""
    property string pageImageUrl: ""
    property int pageCount: 0
    property int currentPage: 0
    // Scale is applied to the rendered page image; the Flickable then exposes
    // the enlarged dimensions for horizontal and vertical panning.
    property real zoomScale: 1.0

    function zoomIn() { zoomScale = Math.min(4.0, zoomScale + 0.25) }
    function zoomOut() { zoomScale = Math.max(1.0, zoomScale - 0.25) }
    function resetZoom() { zoomScale = 1.0 }

    onOpenedChanged: {
        if (opened)
            resetZoom()
    }

    signal closeRequested()
    signal previousRequested()
    signal nextRequested()

    Rectangle {
        anchors.fill: parent
        visible: root.opened
        color: "#F0141A20"
        z: 1002

        Rectangle {
            id: header
            anchors.top: parent.top
            anchors.left: parent.left
            anchors.right: parent.right
            height: units.gu(7)
            color: "#FF202A35"

            Label {
                anchors.left: parent.left
                anchors.right: zoomOutButton.left
                anchors.leftMargin: units.gu(2)
                anchors.rightMargin: units.gu(1)
                anchors.verticalCenter: parent.verticalCenter
                text: root.fileName
                color: "white"
                elide: Text.ElideMiddle
            }

            Rectangle {
                id: zoomOutButton
                anchors.right: zoomResetButton.left
                anchors.verticalCenter: parent.verticalCenter
                width: units.gu(4)
                height: units.gu(5)
                color: "#BB405060"
                radius: units.gu(1)
                Label { anchors.centerIn: parent; text: "−"; color: "white"; fontSize: "large" }
                MouseArea { anchors.fill: parent; enabled: root.zoomScale > 1.0; onClicked: root.zoomOut() }
                opacity: root.zoomScale > 1.0 ? 1.0 : 0.45
            }

            Rectangle {
                id: zoomResetButton
                anchors.right: zoomInButton.left
                anchors.verticalCenter: parent.verticalCenter
                width: units.gu(5)
                height: units.gu(5)
                color: "#BB405060"
                radius: units.gu(1)
                Label { anchors.centerIn: parent; text: Math.round(root.zoomScale * 100) + "%"; color: "white"; fontSize: "small" }
                MouseArea { anchors.fill: parent; onClicked: root.resetZoom() }
            }

            Rectangle {
                id: zoomInButton
                anchors.right: closeButton.left
                anchors.verticalCenter: parent.verticalCenter
                width: units.gu(4)
                height: units.gu(5)
                color: "#BB405060"
                radius: units.gu(1)
                Label { anchors.centerIn: parent; text: "+"; color: "white"; fontSize: "large" }
                MouseArea { anchors.fill: parent; enabled: root.zoomScale < 4.0; onClicked: root.zoomIn() }
                opacity: root.zoomScale < 4.0 ? 1.0 : 0.45
            }

            Rectangle {
                id: closeButton
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                anchors.rightMargin: units.gu(1)
                width: units.gu(5)
                height: units.gu(5)
                radius: width / 2
                color: "#BB405060"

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
        }

        Flickable {
            id: pageArea
            anchors.top: header.bottom
            anchors.bottom: controls.top
            anchors.left: parent.left
            anchors.right: parent.right
            contentWidth: Math.max(width, pagePinch.width)
            contentHeight: Math.max(height, pagePinch.height)
            clip: true
            flickableDirection: Flickable.HorizontalAndVerticalFlick

            // A tap on the dimmed page backdrop dismisses the reader, matching
            // the image viewer. Flickable still takes over drag gestures for
            // page navigation, while pinch gestures are handled by PinchArea.
            MouseArea {
                anchors.fill: parent
                z: 0
                onClicked: root.closeRequested()
            }

            PinchArea {
                id: pagePinch
                width: pageArea.width * root.zoomScale
                height: pageImage.height
                z: 1
                pinch.minimumScale: 1.0
                pinch.maximumScale: 4.0
                pinch.dragAxis: Pinch.XAndYAxis

                onPinchUpdated: {
                    var nextScale = root.zoomScale * pinch.scale / pinch.previousScale
                    root.zoomScale = Math.max(1.0, Math.min(4.0, nextScale))
                }

                Image {
                    id: pageImage
                    anchors.fill: parent
                    height: sourceSize.width > 0
                            ? pagePinch.width * sourceSize.height / sourceSize.width
                            : pageArea.height * root.zoomScale
                    source: root.opened ? root.pageImageUrl : ""
                    fillMode: Image.PreserveAspectFit
                    asynchronous: true
                    cache: false
                }
            }
        }

        Rectangle {
            id: controls
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            height: units.gu(9)
            color: "#FF202A35"

            Row {
                anchors.centerIn: parent
                spacing: units.gu(3)

                Button {
                    text: i18n.tr("Previous")
                    enabled: root.currentPage > 0
                    onClicked: root.previousRequested()
                }

                Label {
                    anchors.verticalCenter: parent.verticalCenter
                    text: (root.currentPage + 1) + " / " + root.pageCount
                    color: "white"
                    font.bold: true
                }

                Button {
                    text: i18n.tr("Next")
                    enabled: root.currentPage + 1 < root.pageCount
                    onClicked: root.nextRequested()
                }
            }
        }
    }
}
