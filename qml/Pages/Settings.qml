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
    text: i18n.tr("Configure removable storage for vaults.")

    // Keep the latest storage action result visible until the dialog closes.
    property string externalTestResult: ""

    Label {
        width: parent.width
        wrapMode: Text.WordWrap
        text: i18n.tr("External vault folder (must be inside the SD card's Documents directory). New vaults will be created there.")
    }

    TextField {
        id: externalVaultPathField
        width: parent.width
        text: VaultManager.externalVaultDirectory
        placeholderText: "/media/phablet/VIT/Documents/Stronghold"
        inputMethodHints: Qt.ImhNoPredictiveText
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

    Button {
        width: parent.width
        text: i18n.tr("Close")
        onClicked: PopupUtils.close(settingsDialog)
    }
}
