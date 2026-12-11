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

    // Keep the SD-card controls collapsed until the user opens this section.
    property bool externalStorageExpanded: false

    // Keep the latest storage action result visible until the dialog closes.
    property string externalTestResult: ""

    // The selected destination is always Documents/Stronghold on a mounted
    // volume. The backend owns the persistent selection and validates it.
    property int selectedStorageIndex: -1

    Button {
        width: parent.width
        text: settingsDialog.externalStorageExpanded
              ? i18n.tr("SD card storage  ▴")
              : i18n.tr("SD card storage  ▾")
        onClicked: {
            settingsDialog.externalStorageExpanded =
                    !settingsDialog.externalStorageExpanded
            if (settingsDialog.externalStorageExpanded)
                VaultManager.refreshExternalStorageLocations()
        }
    }

    Column {
        width: parent.width
        spacing: units.gu(1)
        visible: settingsDialog.externalStorageExpanded

        Label {
            width: parent.width
            wrapMode: Text.WordWrap
            text: i18n.tr("Choose a mounted SD card. Stronghold will use Documents/Stronghold on that card.")
        }

        Label {
            width: parent.width
            wrapMode: Text.WordWrap
            text: i18n.tr("Always lock Stronghold and wait for the vault to close before safely ejecting the SD card. Automatic removal detection is a fallback, not a substitute for locking before removal.")
            color: theme.palette.normal.negative
        }

        OptionSelector {
            id: externalStorageSelector
            width: parent.width
            text: i18n.tr("Removable storage")
            model: VaultManager.availableExternalStorageLocations
            selectedIndex: settingsDialog.selectedStorageIndex
            enabled: model.length > 0
            onSelectedIndexChanged: settingsDialog.selectedStorageIndex = selectedIndex
        }

        Label {
            width: parent.width
            visible: VaultManager.availableExternalStorageLocations.length === 0
            wrapMode: Text.WordWrap
            text: i18n.tr("No removable SD card with an accessible Documents folder was found. Insert the card and refresh.")
            opacity: 0.8
        }

        Label {
            width: parent.width
            visible: VaultManager.externalVaultDirectory.length > 0 &&
                     VaultManager.availableExternalStorageLocations.indexOf(
                         VaultManager.externalVaultDirectory) < 0
            wrapMode: Text.WordWrap
            text: i18n.tr("The previously selected card is not currently mounted. Its saved location has been retained.")
            color: theme.palette.normal.negative
        }

        Row {
            width: parent.width
            spacing: units.gu(1)

            Button {
                width: (parent.width - parent.spacing) / 2
                text: i18n.tr("Refresh")
                onClicked: {
                    VaultManager.refreshExternalStorageLocations()
                    settingsDialog.selectedStorageIndex =
                            VaultManager.availableExternalStorageLocations.indexOf(
                                VaultManager.externalVaultDirectory)
                    settingsDialog.externalTestResult = ""
                }
            }

            Button {
                width: (parent.width - parent.spacing) / 2
                text: i18n.tr("Use selected card")
                enabled: settingsDialog.selectedStorageIndex >= 0 &&
                         settingsDialog.selectedStorageIndex <
                         VaultManager.availableExternalStorageLocations.length
                onClicked: {
                    var destination =
                            VaultManager.availableExternalStorageLocations[
                                settingsDialog.selectedStorageIndex]
                    if (VaultManager.configureExternalVaultDirectory(destination)) {
                        settingsDialog.externalTestResult =
                                i18n.tr("External vault location saved. New vaults will be stored on this card.")
                    } else {
                        settingsDialog.externalTestResult = VaultManager.lastError
                    }
                }
            }
        }

        Button {
            width: parent.width
            text: i18n.tr("Test selected card access")
            enabled: VaultManager.externalVaultDirectory.length > 0
            onClicked: {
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

    Connections {
        target: VaultManager
        onExternalStorageLocationsChanged: {
            settingsDialog.selectedStorageIndex =
                    VaultManager.availableExternalStorageLocations.indexOf(
                        VaultManager.externalVaultDirectory)
        }
    }

    Component.onCompleted: {
        VaultManager.refreshExternalStorageLocations()
        settingsDialog.selectedStorageIndex =
                VaultManager.availableExternalStorageLocations.indexOf(
                    VaultManager.externalVaultDirectory)
    }

    Button {
        width: parent.width
        text: i18n.tr("Close")
        onClicked: PopupUtils.close(settingsDialog)
    }
}
