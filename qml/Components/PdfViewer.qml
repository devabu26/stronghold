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
                anchors.right: closeButton.left
                anchors.leftMargin: units.gu(2)
                anchors.rightMargin: units.gu(1)
                anchors.verticalCenter: parent.verticalCenter
                text: root.fileName
                color: "white"
                elide: Text.ElideMiddle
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
            contentWidth: width
            contentHeight: Math.max(height, pageImage.implicitHeight)
            clip: true
            flickableDirection: Flickable.VerticalFlick

            Image {
                id: pageImage
                width: pageArea.width
                height: Math.min(pageArea.height * 2.5,
                                 pageArea.width * (sourceSize.height > 0
                                     ? sourceSize.height / sourceSize.width : 1.414))
                anchors.horizontalCenter: parent.horizontalCenter
                source: root.opened ? root.pageImageUrl : ""
                fillMode: Image.PreserveAspectFit
                asynchronous: true
                cache: false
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
