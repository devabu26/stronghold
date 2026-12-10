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

    signal deleteRequested(string fileId, string fileName)

    spacing: units.gu(2)

    Label {
        Layout.fillWidth: true
        text: root.title
        fontSize: "x-large"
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
        visible: root.files.length === 0
        wrapMode: Text.WordWrap
        opacity: 0.7
        text: root.emptyText
    }

    Repeater {
        model: root.files

        delegate: Rectangle {
            Layout.fillWidth: true
            implicitHeight: fileDetails.implicitHeight + units.gu(3)
            radius: units.gu(1)
            color: theme.palette.normal.base
            border.width: 1
            border.color: theme.palette.normal.baseText

            Column {
                id: fileDetails
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                anchors.margins: units.gu(1.5)
                spacing: units.gu(0.4)

                Label {
                    width: parent.width
                    text: modelData.name
                    font.bold: true
                    elide: Text.ElideMiddle
                }
                Label {
                    width: parent.width
                    text: modelData.mimeType + "  •  "
                          + Number(modelData.size).toLocaleString()
                          + " " + i18n.tr("bytes")
                    opacity: 0.7
                    fontSize: "small"
                    elide: Text.ElideRight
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
