/*
 * Stronghold initial vault interface.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import QtQuick 2.7
import Lomiri.Components 1.3
import Lomiri.Components.Popups 1.3
import QtQuick.Layouts 1.3
import Ubuntu.Content 0.1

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
    property var deletionDialogObject: null
    property var activeTransfer: null
    property string importCategory: "Documents"
    property string importMessage: ""
    property string pendingDeleteFileId: ""
    property string pendingDeleteFileName: ""
    property var fileDeletionDialogObject: null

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
            deletionDialogObject = PopupUtils.open(deletionDialogComponent)
        }
    }

    function requestFileDeletion(fileId, fileName) {
        root.pendingDeleteFileId = fileId
        root.pendingDeleteFileName = fileName
        root.fileDeletionDialogObject = PopupUtils.open(fileDeletionDialogComponent)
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
                    iconName: "add"
                    text: i18n.tr("Create vault")
                    visible: root.screen === "vaults"
                    onTriggered: {
                        vaultNameField.text = ""
                        createPasswordField.text = ""
                        confirmPasswordField.text = ""
                        root.screen = "create"
                    }
                },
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
            contentHeight: contentColumn.height + units.gu(4)
            clip: true

            ColumnLayout {
                id: contentColumn
                width: parent.width - units.gu(4)
                height: implicitHeight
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
                        text: i18n.tr("Select a vault to unlock it.")
                        opacity: 0.75
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: VaultManager.availableVaultIds.length === 0
                        wrapMode: Text.WordWrap
                        text: i18n.tr("No vaults yet. Tap + in the top-right corner to create your first vault.")
                        opacity: 0.7
                    }

                    // A two-column grid of square vault cards. The card body
                    // opens the vault; the small delete control is independent.
                    GridView {
                        id: vaultGrid
                        Layout.fillWidth: true
                        Layout.preferredHeight: count === 0 ? 0
                            : Math.ceil(count / 2) * cellHeight
                        interactive: false
                        clip: false
                        model: VaultManager.availableVaultIds
                        cellWidth: width / 2
                        cellHeight: cellWidth + units.gu(2)

                        delegate: Item {
                            width: vaultGrid.cellWidth - units.gu(1)
                            height: width

                            Rectangle {
                                id: vaultCard
                                anchors.fill: parent
                                radius: units.gu(2)
                                color: theme.palette.normal.base
                                border.width: 1
                                border.color: theme.palette.normal.baseText
                                opacity: 0.96

                                // Name banner across the top of the card.
                                Rectangle {
                                    id: nameBanner
                                    anchors.top: parent.top
                                    anchors.left: parent.left
                                    anchors.right: parent.right
                                    height: units.gu(5)
                                    radius: units.gu(2)
                                    color: theme.palette.normal.focus
                                }
                                Rectangle {
                                    anchors.left: nameBanner.left
                                    anchors.right: nameBanner.right
                                    anchors.bottom: nameBanner.bottom
                                    height: units.gu(2)
                                    color: nameBanner.color
                                }
                                Label {
                                    anchors.left: parent.left
                                    anchors.leftMargin: units.gu(1.5)
                                    anchors.right: removeIcon.left
                                    anchors.rightMargin: units.gu(0.5)
                                    anchors.verticalCenter: nameBanner.verticalCenter
                                    text: index < VaultManager.availableVaultNames.length
                                          ? VaultManager.availableVaultNames[index]
                                          : i18n.tr("Unnamed vault")
                                    color: "#ffffff"
                                    font.bold: true
                                    elide: Text.ElideRight
                                    verticalAlignment: Text.AlignVCenter
                                }

                                Icon {
                                    id: removeIcon
                                    z: 2
                                    anchors.right: parent.right
                                    anchors.rightMargin: units.gu(1)
                                    anchors.verticalCenter: nameBanner.verticalCenter
                                    width: units.gu(2.5)
                                    height: units.gu(2.5)
                                    name: "delete"
                                    color: "#ffffff"
                                    MouseArea {
                                        anchors.fill: parent
                                        onClicked: root.requestVaultDeletion(modelData)
                                    }
                                }

                                Icon {
                                    anchors.centerIn: parent
                                    anchors.verticalCenterOffset: units.gu(2)
                                    width: units.gu(8)
                                    height: units.gu(8)
                                    name: "lock"
                                    color: theme.palette.normal.baseText
                                }

                                MouseArea {
                                    anchors.fill: parent
                                    anchors.topMargin: units.gu(5)
                                    onClicked: {
                                        root.selectedVaultId = modelData
                                        root.useRecoveryKey = false
                                        passwordField.text = ""
                                        recoveryField.text = ""
                                        root.screen = "unlock"
                                    }
                                }
                            }
                        }
                    }
                    Button {
                        Layout.fillWidth: true
                        text: i18n.tr("Refresh vault list")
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
                        color: theme.palette.normal.focus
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
                        color: theme.palette.normal.negative
                    }
                    Button {
                        Layout.fillWidth: true
                        text: i18n.tr("I've saved my recovery key")
                        color: theme.palette.normal.focus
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
                        color: theme.palette.normal.focus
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
                    Label {
                        Layout.fillWidth: true
                        text: i18n.tr("Stored files") + " (" + VaultManager.files.length + ")"
                        fontSize: "large"
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: VaultManager.files.length === 0
                        wrapMode: Text.WordWrap
                        opacity: 0.7
                        text: i18n.tr("No files have been imported into this vault yet.")
                    }
                    Repeater {
                        model: VaultManager.files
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
                                    onClicked: root.requestFileDeletion(
                                                   modelData.id, modelData.name)
                                }
                            }
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        text: i18n.tr("Import files")
                        fontSize: "large"
                    }
                    Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        text: root.importMessage
                        visible: root.importMessage.length > 0
                        color: theme.palette.normal.positive
                    }
                    Button {
                        Layout.fillWidth: true
                        text: i18n.tr("Import photos")
                        onClicked: {
                            root.importCategory = "Photos"
                            root.activeTransfer = photoSource.request()
                        }
                    }
                    Button {
                        Layout.fillWidth: true
                        text: i18n.tr("Import videos")
                        onClicked: {
                            root.importCategory = "Videos"
                            root.activeTransfer = videoSource.request()
                        }
                    }
                    Button {
                        Layout.fillWidth: true
                        text: i18n.tr("Import documents or other files")
                        onClicked: {
                            root.importCategory = "Documents"
                            root.activeTransfer = documentSource.request()
                        }
                    }
                    Button {
                        Layout.fillWidth: true
                        text: i18n.tr("Refresh imported files")
                        onClicked: {
                            VaultManager.refreshFiles()
                            root.importMessage = i18n.tr("File list refreshed.")
                        }
                    }
                    Button {
                        Layout.fillWidth: true
                        text: i18n.tr("Lock vault")
                        onClicked: {
                            root.importMessage = ""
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
                    color: theme.palette.normal.negative
                }
            }
        }
    }


    // Content Hub is the supported way to receive files from other
    // confined Ubuntu Touch applications. Each peer requests one item;
    // Stronghold copies it into encrypted storage and never deletes the source.
    ContentPeer {
        id: photoSource
        contentType: ContentType.Pictures
        handler: ContentHandler.Source
        selectionType: ContentTransfer.Single
    }
    ContentPeer {
        id: videoSource
        contentType: ContentType.Videos
        handler: ContentHandler.Source
        selectionType: ContentTransfer.Single
    }
    ContentPeer {
        id: documentSource
        contentType: ContentType.Documents
        handler: ContentHandler.Source
        selectionType: ContentTransfer.Single
    }

    Connections {
        target: root.activeTransfer
        onStateChanged: {
            if (!root.activeTransfer)
                return
            if (root.activeTransfer.state === ContentTransfer.Collected) {
                root.activeTransfer.finalize()
            } else if (root.activeTransfer.state === ContentTransfer.Charged) {
                var imported = 0
                var items = root.activeTransfer.items
                for (var i = 0; i < items.length; ++i) {
                    var item = items[i]
                    var itemName = item.name ? item.name : "Imported file"
                    var itemMime = item.mimeType ? item.mimeType : "application/octet-stream"
                    if (VaultManager.importFile(item.url.toString(),
                                                itemName, itemMime,
                                                root.importCategory)) {
                        imported++
                    }
                }
                root.importMessage = imported > 0
                    ? i18n.tr("Successfully imported") + " " + imported
                      + " " + i18n.tr("file(s). Originals were left unchanged.")
                    : VaultManager.lastError
                root.activeTransfer = null
            } else if (root.activeTransfer.state === ContentTransfer.Aborted) {
                root.importMessage = i18n.tr("Import cancelled.")
                root.activeTransfer = null
            }
        }
    }

    // File deletion is deliberately separate from vault deletion and
    // always requires an explicit confirmation.
    Component {
        id: fileDeletionDialogComponent

        Dialog {
            id: fileDeletionDialog
            title: i18n.tr("Delete file?")
            text: i18n.tr("Are you sure you want to permanently delete this file from the current vault? This cannot be undone. Any original file outside Stronghold will remain untouched.")

            Label {
                width: parent.width
                wrapMode: Text.WordWrap
                text: root.pendingDeleteFileName
                font.bold: true
            }
            Button {
                text: i18n.tr("Cancel")
                onClicked: {
                    root.pendingDeleteFileId = ""
                    root.pendingDeleteFileName = ""
                    root.fileDeletionDialogObject = null
                    PopupUtils.close(fileDeletionDialog)
                }
            }
            Button {
                text: i18n.tr("Delete permanently")
                color: theme.palette.normal.negative
                onClicked: {
                    if (VaultManager.removeImportedFile(root.pendingDeleteFileId)) {
                        root.importMessage = i18n.tr("File deleted from this vault.")
                        root.pendingDeleteFileId = ""
                        root.pendingDeleteFileName = ""
                        root.fileDeletionDialogObject = null
                        PopupUtils.close(fileDeletionDialog)
                    }
                }
            }
            Label {
                width: parent.width
                wrapMode: Text.WordWrap
                visible: VaultManager.lastError.length > 0
                text: VaultManager.lastError
                color: theme.palette.normal.negative
            }
            Component.onDestruction: {
                root.pendingDeleteFileId = ""
                root.pendingDeleteFileName = ""
                root.fileDeletionDialogObject = null
            }
        }
    }

    // The generated PIN prevents accidental taps; it is not an identity
    // credential because it is intentionally visible to the user.
    Component {
        id: deletionDialogComponent

        Dialog {
            id: deletionDialog
            title: i18n.tr("Permanently remove vault")
            text: i18n.tr("This removes the vault and its encrypted files from this device. Separate backups are not affected. Flash storage may retain old data blocks, so this is not a guaranteed forensic wipe. This action cannot be undone through Stronghold.")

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
                color: theme.palette.normal.negative
            }
            Button {
                text: i18n.tr("Cancel")
                onClicked: {
                    VaultManager.cancelVaultDeletion()
                    root.pendingDeleteVaultId = ""
                    root.deletionDialogObject = null
                    PopupUtils.close(deletionDialog)
                }
            }
            Button {
                text: i18n.tr("Permanently delete")
                color: theme.palette.normal.negative
                enabled: deletionPinField.text.length === 6
                onClicked: {
                    if (VaultManager.confirmVaultDeletion(
                                root.pendingDeleteVaultId, deletionPinField.text)) {
                        root.pendingDeleteVaultId = ""
                        root.deletionDialogObject = null
                        PopupUtils.close(deletionDialog)
                        root.showVaults()
                    } else {
                        deletionPinField.text = ""
                    }
                }
            }

            Component.onDestruction: {
                VaultManager.cancelVaultDeletion()
                root.pendingDeleteVaultId = ""
                root.deletionDialogObject = null
            }
        }
    }

    Component.onCompleted: VaultManager.refreshVaults()
}
