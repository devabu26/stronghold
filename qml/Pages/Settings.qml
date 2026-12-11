/*
 * Stronghold application settings dialog.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import QtQuick 2.7
import Lomiri.Components 1.3
import Lomiri.Components.Popups 1.3

Dialog {
    id: settingsDialog
    title: i18n.tr("Settings")
    text: i18n.tr("Configure Stronghold application settings.")

    // The SD-card controls stay collapsed until the user opens this section.
    property bool externalStorageExpanded: false

    // Keep the latest storage action result visible until the dialog closes.
    property string externalTestResult: ""

    Button {
        width: parent.width
        text: settingsDialog.externalStorageExpanded
              ? i18n.tr("SD card storage  ▴")
              : i18n.tr("SD card storage  ▾")
        onClicked: settingsDialog.externalStorageExpanded =
                       !settingsDialog.externalStorageExpanded
    }

    // Group all removable-storage controls inside the expandable section.
    Column {
        width: parent.width
        spacing: units.gu(1)
        visible: settingsDialog.externalStorageExpanded

        Label {
            width: parent.width
            wrapMode: Text.WordWrap
            text: i18n.tr("External vault folder (must be inside the SD card's Documents directory). New vaults will be created there.")
        }

        Label {
            width: parent.width
            wrapMode: Text.WordWrap
            text: i18n.tr("Always lock Stronghold and wait for the vault to close before safely ejecting the SD card. Automatic removal detection is a fallback, not a substitute for locking before removal.")
            color: theme.palette.normal.negative
        }

        // Overlay a darker example path because Lomiri's TextField does not
        // expose a placeholder colour property. It remains a hint, not a
        // pre-filled value, and disappears while the user edits the field.
        Item {
            width: parent.width
            height: externalVaultPathField.height

            TextField {
                id: externalVaultPathField
                anchors.fill: parent
                text: VaultManager.externalVaultDirectory
                placeholderText: ""
                inputMethodHints: Qt.ImhNoPredictiveText
            }

            Label {
                anchors.left: parent.left
                anchors.leftMargin: units.gu(1)
                anchors.verticalCenter: parent.verticalCenter
                visible: externalVaultPathField.text.length === 0 &&
                         !externalVaultPathField.activeFocus
                text: "/media/phablet"
                color: "#555555"
                enabled: false
            }
        }

        Button {
            width: parent.width
            text: i18n.tr("Save external vault location")
            onClicked: {
                if (VaultManager.configureExternalVaultDirectory(externalVaultPathField.text)) {
                    settingsDialog.externalTestResult =
                            externalVaultPathField.text.trim().length > 0
                            ? i18n.tr("External vault location saved. New vaults will be stored there.")
                            : i18n.tr("External vault storage disabled. Existing external vaults remain on the card.")
                } else {
                    settingsDialog.externalTestResult = VaultManager.lastError
                }
            }
        }

        Button {
            width: parent.width
            text: i18n.tr("Test SD card access")
            onClicked: {
                settingsDialog.externalTestResult = ""
                if (VaultManager.testExternalStorageAccess()) {
                    settingsDialog.externalTestResult =
                            i18n.tr("SD card read/write test succeeded. Temporary test data was removed.")
                } else {
                    settingsDialog.externalTestResult = VaultManager.lastError
                }
            }
        }

        Label {
            width: parent.width
            visible: settingsDialog.externalTestResult.length > 0
            wrapMode: Text.WordWrap
            text: settingsDialog.externalTestResult
            color: settingsDialog.externalTestResult.indexOf(i18n.tr("succeeded")) >= 0
                   ? theme.palette.normal.positive
                   : theme.palette.normal.negative
        }
    }

    Button {
        width: parent.width
        text: i18n.tr("Close")
        onClicked: PopupUtils.close(settingsDialog)
    }
}
