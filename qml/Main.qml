/*
 * Stronghold initial vault interface.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import QtQuick 2.7
import Lomiri.Components 1.3
import QtQuick.Layouts 1.3

MainView {
    id: root
    objectName: "mainView"
    applicationName: "stronghold.madabu"

    width: units.gu(45)
    height: units.gu(75)

    property string screen: "vaults"
    property string selectedVaultId: ""
    property bool useRecoveryKey: false
    property string pendingDeleteVaultId: ""

    function showVaults() {
        screen = "vaults"
        selectedVaultId = ""
        useRecoveryKey = false
        passwordField.text = ""
        recoveryField.text = ""
        VaultManager.refreshVaults()
    }

    function requestVaultDeletion(vaultId) {
        if (VaultManager.beginVaultDeletion(vaultId)) {
            pendingDeleteVaultId = vaultId
            deletionPinField.text = ""
            deletionDialog.show()
        }
    }

    function unlockSelectedVault() {
        var opened = false
        if (useRecoveryKey) {
            opened = VaultManager.unlockVaultWithRecoveryKey(
                        selectedVaultId, recoveryField.text.trim())
        } else {
            opened = VaultManager.unlockVaultWithPassword(
                        selectedVaultId, passwordField.text)
        }

        if (opened) {
            passwordField.text = ""
            recoveryField.text = ""
            screen = "home"
        }
    }

    Page {
        anchors.fill: parent

        header: PageHeader {
            id: pageHeader
            title: {
                if (root.screen === "create") return i18n.tr("Create vault")
                if (root.screen === "recovery") return i18n.tr("Save recovery key")
                if (root.screen === "unlock") return i18n.tr("Unlock vault")
                if (root.screen === "home") return VaultManager.activeVaultName
                return i18n.tr("Stronghold")
            }
            leadingActionBar.actions: [
                Action {
                    iconName: "back"
                    text: i18n.tr("Back")
                    visible: root.screen === "create" || root.screen === "unlock"
                    onTriggered: root.showVaults()
                }
            ]
            trailingActionBar.actions: [
                Action {
                    iconName: "lock"
                    text: i18n.tr("Lock")
                    visible: root.screen === "home"
                    onTriggered: {
                        VaultManager.lockVault()
                        root.showVaults()
                    }
                }
            ]
        }

        Flickable {
            anchors {
                top: pageHeader.bottom
                left: parent.left
                right: parent.right
                bottom: parent.bottom
            }
            contentWidth: width
            contentHeight: contentColumn.implicitHeight + units.gu(4)
            clip: true

            ColumnLayout {
                id: contentColumn
                width: parent.width - units.gu(4)
                x: units.gu(2)
                y: units.gu(2)
                spacing: units.gu(2)

                ColumnLayout {
                    Layout.fillWidth: true
                    visible: root.screen === "vaults"
                    spacing: units.gu(2)

                    Label {
                        Layout.fillWidth: true
                        text: i18n.tr("Your vaults")
                        fontSize: "x-large"
                    }
                    Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        text: i18n.tr("Choose a vault to unlock, or create a new one.")
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: VaultManager.availableVaultIds.length === 0
                        wrapMode: Text.WordWrap
                        text: i18n.tr("No vaults found yet. Create your first vault to get started.")
                        opacity: 0.7
                    }
                    Repeater {
                        model: VaultManager.availableVaultIds
                        delegate: RowLayout {
                            Layout.fillWidth: true
                            spacing: units.gu(1)

                            Button {
                                Layout.fillWidth: true
                                text: index < VaultManager.availableVaultNames.length
                                      ? VaultManager.availableVaultNames[index]
                                      : i18n.tr("Unnamed vault")
                                onClicked: {
                                    root.selectedVaultId = modelData
                                    root.useRecoveryKey = false
                                    passwordField.text = ""
                                    recoveryField.text = ""
                                    root.screen = "unlock"
                                }
                            }
                            Button {
                                text: i18n.tr("Remove")
                                color: UbuntuColors.red
                                onClicked: root.requestVaultDeletion(modelData)
                            }
                        }
                    }
                    Button {
                        Layout.fillWidth: true
                        text: i18n.tr("Create a vault")
                        color: theme.palette.highlight
                        onClicked: {
                            vaultNameField.text = ""
                            createPasswordField.text = ""
                            confirmPasswordField.text = ""
                            root.screen = "create"
                        }
                    }
                    Button {
                        Layout.fillWidth: true
                        text: i18n.tr("Refresh")
                        onClicked: VaultManager.refreshVaults()
                    }
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    visible: root.screen === "create"
                    spacing: units.gu(2)
                    Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        text: i18n.tr("Choose a name and a strong password. Your password cannot be recovered by Stronghold.")
                    }
                    TextField {
                        id: vaultNameField
                        Layout.fillWidth: true
                        placeholderText: i18n.tr("Vault name")
                        inputMethodHints: Qt.ImhNoPredictiveText
                    }
                    TextField {
                        id: createPasswordField
                        Layout.fillWidth: true
                        placeholderText: i18n.tr("Password")
                        echoMode: TextInput.Password
                    }
                    TextField {
                        id: confirmPasswordField
                        Layout.fillWidth: true
                        placeholderText: i18n.tr("Confirm password")
                        echoMode: TextInput.Password
                    }
                    Button {
                        Layout.fillWidth: true
                        text: i18n.tr("Create vault")
                        color: theme.palette.highlight
                        enabled: vaultNameField.text.trim().length > 0 &&
                                 createPasswordField.text.length > 0 &&
                                 confirmPasswordField.text.length > 0
                        onClicked: {
                            if (VaultManager.createVault(
                                        vaultNameField.text,
                                        createPasswordField.text,
                                        confirmPasswordField.text)) {
                                createPasswordField.text = ""
                                confirmPasswordField.text = ""
                                root.screen = VaultManager.recoveryKey.length > 0
                                              ? "recovery" : "home"
                            }
                        }
                    }
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    visible: root.screen === "recovery"
                    spacing: units.gu(2)
                    Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        text: i18n.tr("This is your vault recovery key. It is shown only once. Store it somewhere secure and separate from your device.")
                    }
                    Rectangle {
                        Layout.fillWidth: true
                        implicitHeight: recoveryText.implicitHeight + units.gu(3)
                        color: theme.palette.normal.base
                        radius: units.gu(1)
                        TextEdit {
                            id: recoveryText
                            anchors.fill: parent
                            anchors.margins: units.gu(1.5)
                            text: VaultManager.recoveryKey
                            readOnly: true
                            selectByMouse: true
                            wrapMode: TextEdit.WrapAnywhere
                            color: theme.palette.normal.baseText
                            font.family: "monospace"
                            font.pixelSize: units.gu(2)
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        text: i18n.tr("Anyone with this key can unlock your vault. Do not share it or store it inside the vault it protects.")
                        color: UbuntuColors.orange
                    }
                    Button {
                        Layout.fillWidth: true
                        text: i18n.tr("I've saved my recovery key")
                        color: theme.palette.highlight
                        onClicked: {
                            VaultManager.clearRecoveryKey()
                            root.screen = "home"
                        }
                    }
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    visible: root.screen === "unlock"
                    spacing: units.gu(2)
                    Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        text: root.useRecoveryKey
                              ? i18n.tr("Enter the recovery key for this vault.")
                              : i18n.tr("Enter your vault password.")
                    }
                    TextField {
                        id: passwordField
                        Layout.fillWidth: true
                        visible: !root.useRecoveryKey
                        placeholderText: i18n.tr("Vault password")
                        echoMode: TextInput.Password
                    }
                    TextField {
                        id: recoveryField
                        Layout.fillWidth: true
                        visible: root.useRecoveryKey
                        placeholderText: i18n.tr("64-character recovery key")
                        inputMethodHints: Qt.ImhNoPredictiveText
                    }
                    Button {
                        Layout.fillWidth: true
                        text: i18n.tr("Unlock")
                        color: theme.palette.highlight
                        enabled: root.useRecoveryKey
                                 ? recoveryField.text.trim().length > 0
                                 : passwordField.text.length > 0
                        onClicked: root.unlockSelectedVault()
                    }
                    Button {
                        Layout.fillWidth: true
                        text: root.useRecoveryKey
                              ? i18n.tr("Use password instead")
                              : i18n.tr("Use recovery key instead")
                        onClicked: {
                            root.useRecoveryKey = !root.useRecoveryKey
                            passwordField.text = ""
                            recoveryField.text = ""
                        }
                    }
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    visible: root.screen === "home"
                    spacing: units.gu(2)
                    Label {
                        Layout.fillWidth: true
                        text: i18n.tr("Your vault is unlocked")
                        fontSize: "x-large"
                    }
                    Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        text: i18n.tr("Welcome to") + " " + VaultManager.activeVaultName
                    }
                    Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        opacity: 0.7
                        text: i18n.tr("Your private space is ready. Photos, videos, folders and secure imports will appear here as those features are implemented.")
                    }
                    Button {
                        Layout.fillWidth: true
                        text: i18n.tr("Lock vault")
                        onClicked: {
                            VaultManager.lockVault()
                            root.showVaults()
                        }
                    }
                }

                Label {
                    Layout.fillWidth: true
                    visible: VaultManager.lastError.length > 0
                    wrapMode: Text.WordWrap
                    text: VaultManager.lastError
                    color: UbuntuColors.red
                }
            }
        }
    }


    // The generated PIN prevents accidental taps; it is not an identity
    // credential because it is intentionally visible to the user.
    Dialog {
        id: deletionDialog
        title: i18n.tr("Permanently remove vault")
        text: i18n.tr("This removes the vault and its encrypted files from this device. Separate backups are not affected. Flash storage may retain old data blocks, so this is not a guaranteed forensic wipe. This action cannot be undone through Stronghold.")

        onVisibleChanged: {
            if (!visible) {
                VaultManager.cancelVaultDeletion()
                deletionPinField.text = ""
                root.pendingDeleteVaultId = ""
            }
        }

        Column {
            width: parent.width
            spacing: units.gu(1)

            Label {
                width: parent.width
                wrapMode: Text.WordWrap
                text: i18n.tr("Enter this six-digit confirmation PIN:")
            }
            Label {
                width: parent.width
                horizontalAlignment: Text.AlignHCenter
                text: VaultManager.deletionPin
                font.family: "monospace"
                fontSize: "x-large"
                font.bold: true
            }
            TextField {
                id: deletionPinField
                width: parent.width
                placeholderText: i18n.tr("Six-digit PIN")
                inputMethodHints: Qt.ImhDigitsOnly | Qt.ImhNoPredictiveText
                maximumLength: 6
            }
            Label {
                width: parent.width
                wrapMode: Text.WordWrap
                visible: VaultManager.lastError.length > 0
                text: VaultManager.lastError
                color: UbuntuColors.red
            }
        }

        Button {
            text: i18n.tr("Cancel")
            onClicked: deletionDialog.hide()
        }
        Button {
            text: i18n.tr("Permanently delete")
            color: UbuntuColors.red
            enabled: deletionPinField.text.length === 6
            onClicked: {
                if (VaultManager.confirmVaultDeletion(
                            root.pendingDeleteVaultId, deletionPinField.text)) {
                    deletionDialog.hide()
                    root.showVaults()
                } else {
                    deletionPinField.text = ""
                }
            }
        }
    }

    Component.onCompleted: VaultManager.refreshVaults()
}
