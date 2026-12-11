/*
 * Stronghold application landing and navigation controller.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import QtQuick 2.7
import Lomiri.Components 1.3
import Lomiri.Components.Popups 1.3
import QtQuick.Layouts 1.3
import Ubuntu.Content 0.1
import "Pages" as Pages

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
    property string currentFolderId: ""
    property string currentFolderName: ""
    property var folderHistory: []
    property string importFolderId: ""
    property string pendingMoveFileId: ""
    property string pendingMoveFolderId: ""
    property string pendingMoveObjectType: "file"
    property var moveDialogObject: null
    property string pendingDeleteFileId: ""
    property string pendingDeleteFileName: ""
    property var fileDeletionDialogObject: null
    property var folderCreationDialogObject: null
    property string pendingDeleteFolderId: ""
    property string pendingDeleteFolderName: ""
    property var folderDeletionDialogObject: null
    property string selectedObjectType: ""
    property string selectedObjectId: ""
    property string selectedObjectName: ""

    function showVaults() {
        root.clearSelection()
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

    /** Return only the files belonging to the currently selected library page. */
    function filesForPage(page) {
        var category = page === "photos" ? "Photos"
                     : page === "videos" ? "Videos" : "Documents"
        var matching = []
        var allFiles = VaultManager.files
        for (var i = 0; i < allFiles.length; ++i) {
            if (allFiles[i].category === category && allFiles[i].folderId === root.currentFolderId)
                matching.push(allFiles[i])
        }
        return matching
    }

    function foldersForCurrentLocation() {
        var matching = []
        var allFolders = VaultManager.folders
        for (var i = 0; i < allFolders.length; ++i) {
            if (allFolders[i].parentId === root.currentFolderId)
                matching.push(allFolders[i])
        }
        return matching
    }

    function openFolder(folderId, folderName) {
        var next = root.folderHistory.slice(0)
        next.push({ id: root.currentFolderId, name: root.currentFolderName })
        root.folderHistory = next
        root.clearSelection()
        root.currentFolderId = folderId
        root.currentFolderName = folderName
    }

    function goUpFolder() {
        if (root.folderHistory.length === 0) {
            root.currentFolderId = ""
            root.currentFolderName = ""
            return
        }
        root.clearSelection()
        var next = root.folderHistory.slice(0)
        var previous = next.pop()
        root.folderHistory = next
        root.currentFolderId = previous.id
        root.currentFolderName = previous.name
    }

    function createFolder(name, parentId) {
        if (VaultManager.createFolder(name, parentId))
            root.importMessage = i18n.tr("Folder created.")
        else
            root.importMessage = VaultManager.lastError
    }

    function requestFolderCreation() {
        root.folderCreationDialogObject = PopupUtils.open(folderCreationDialogComponent)
    }

    function requestFolderDeletion(folderId, folderName) {
        root.pendingDeleteFolderId = folderId
        root.pendingDeleteFolderName = folderName
        root.folderDeletionDialogObject = PopupUtils.open(folderDeletionDialogComponent)
    }

    function folderPath(folderId) {
        var names = []
        var currentId = folderId
        var allFolders = VaultManager.folders
        while (currentId.length > 0) {
            var found = false
            for (var i = 0; i < allFolders.length; ++i) {
                if (allFolders[i].id === currentId) {
                    names.unshift(allFolders[i].name)
                    currentId = allFolders[i].parentId
                    found = true
                    break
                }
            }
            if (!found)
                break
        }
        return names.join(" / ")
    }

    /** Open the appropriate Ubuntu Touch Content Hub source for this page. */
    function requestImport() {
        importFolderId = currentFolderId
        VaultManager.setExternalTransferActive(true)
        if (screen === "photos") {
            importCategory = "Photos"
            activeTransfer = photoSource.request()
        } else if (screen === "videos") {
            importCategory = "Videos"
            activeTransfer = videoSource.request()
        } else if (screen === "files") {
            importCategory = "Documents"
            activeTransfer = documentSource.request()
        }
        if (!activeTransfer)
            VaultManager.setExternalTransferActive(false)
    }

    function openLibraryPage(page) {
        if (!VaultManager.unlocked)
            return
        importMessage = ""
        root.clearSelection()
        screen = page
    }

    function requestFileMove(fileId) {
        root.pendingMoveObjectType = "file"
        root.pendingMoveFileId = fileId
        root.pendingMoveFolderId = ""
        root.moveDialogObject = PopupUtils.open(fileMoveDialogComponent)
    }

    function requestFolderMove(folderId) {
        root.pendingMoveObjectType = "folder"
        root.pendingMoveFolderId = folderId
        root.pendingMoveFileId = ""
        root.moveDialogObject = PopupUtils.open(fileMoveDialogComponent)
    }

    function requestFileDeletion(fileId, fileName) {
        root.pendingDeleteFileId = fileId
        root.pendingDeleteFileName = fileName
        root.fileDeletionDialogObject = PopupUtils.open(fileDeletionDialogComponent)
    }

    function selectObject(objectType, objectId, objectName) {
        root.selectedObjectType = objectType
        root.selectedObjectId = objectId
        root.selectedObjectName = objectName
    }

    function clearSelection() {
        root.selectObject("", "", "")
    }

    function deleteSelectedObject() {
        if (root.selectedObjectType === "folder")
            root.requestFolderDeletion(root.selectedObjectId, root.selectedObjectName)
        else if (root.selectedObjectType === "file")
            root.requestFileDeletion(root.selectedObjectId, root.selectedObjectName)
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
            screen = "photos"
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
                if (root.screen === "photos") return i18n.tr("Photos") + (root.currentFolderName.length ? " / " + root.currentFolderName : "")
                if (root.screen === "videos") return i18n.tr("Videos") + (root.currentFolderName.length ? " / " + root.currentFolderName : "")
                if (root.screen === "files") return i18n.tr("Files") + (root.currentFolderName.length ? " / " + root.currentFolderName : "")
                return i18n.tr("Stronghold")
            }
            leadingActionBar.actions: [
                Action {
                    iconName: "back"
                    text: i18n.tr("Back")
                    visible: root.screen === "create" || root.screen === "unlock" ||
                             ((root.screen === "photos" || root.screen === "videos" || root.screen === "files") && root.currentFolderId.length > 0)
                    onTriggered: {
                        if (root.currentFolderId.length > 0 &&
                            (root.screen === "photos" || root.screen === "videos" || root.screen === "files"))
                            root.goUpFolder()
                        else
                            root.showVaults()
                    }
                }
            ]
            trailingActionBar.actions: [
                Action {
                    iconName: "reload"
                    text: i18n.tr("Refresh vault list")
                    visible: root.screen === "vaults"
                    onTriggered: VaultManager.refreshVaults()
                },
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
                    iconName: "add"
                    text: root.screen === "photos" ? i18n.tr("Add photo")
                          : root.screen === "videos" ? i18n.tr("Add video")
                          : i18n.tr("Add file")
                    visible: root.screen === "photos" || root.screen === "videos" || root.screen === "files"
                    onTriggered: root.requestImport()
                },
                Action {
                    // Use a bundled icon so the folder-plus mark is available
                    // even when the device icon theme lacks folder-new.
                    iconName: "folder"
                    iconSource: "qrc:/assets/folder-plus.svg"
                    text: i18n.tr("Create folder")
                    visible: root.screen === "photos" || root.screen === "videos" || root.screen === "files"
                    onTriggered: root.requestFolderCreation()
                },
                Action {
                    iconName: "lock"
                    text: i18n.tr("Lock")
                    visible: root.screen === "photos" || root.screen === "videos" || root.screen === "files"
                    onTriggered: {
                        VaultManager.lockVault()
                        root.showVaults()
                    }
                }
            ]
        }

        Rectangle {
            id: selectionBar
            anchors {
                top: pageHeader.bottom
                left: parent.left
                right: parent.right
            }
            // Keep the bar in the layout while on a library page so its
            // height and the content below can animate together.
            property bool selectionActive: root.selectedObjectId.length > 0
                    && (root.screen === "photos" || root.screen === "videos"
                        || root.screen === "files")
            visible: root.screen === "photos" || root.screen === "videos"
                     || root.screen === "files"
            height: selectionActive ? units.gu(6) : 0
            opacity: selectionActive ? 1 : 0
            clip: true
            color: theme.palette.normal.background
            border.width: selectionActive ? 1 : 0
            border.color: "#1687ff"

            Behavior on height {
                NumberAnimation {
                    duration: 200
                    easing.type: Easing.OutCubic
                }
            }
            Behavior on opacity {
                NumberAnimation {
                    duration: 150
                    easing.type: Easing.OutQuad
                }
            }

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: units.gu(1)
                anchors.rightMargin: units.gu(1)
                spacing: units.gu(1)

                Label {
                    Layout.fillWidth: true
                    text: root.selectedObjectName
                    elide: Text.ElideMiddle
                    font.bold: true
                }
                Button {
                    visible: root.selectedObjectType === "file" || root.selectedObjectType === "folder"
                    text: i18n.tr("Move")
                    onClicked: {
                        if (root.selectedObjectType === "folder")
                            root.requestFolderMove(root.selectedObjectId)
                        else
                            root.requestFileMove(root.selectedObjectId)
                    }
                }
                Button {
                    text: i18n.tr("Delete")
                    color: theme.palette.normal.negative
                    onClicked: root.deleteSelectedObject()
                }
                Button {
                    text: i18n.tr("Cancel")
                    onClicked: root.clearSelection()
                }
            }
        }

        Flickable {
            id: libraryFlickable
            anchors {
                top: selectionBar.bottom
                left: parent.left
                right: parent.right
                bottom: libraryNavigation.top
            }
            contentWidth: width

            // Tapping unused library space clears the current selection.
            // This background sits behind the cards, so their own gestures
            // continue to handle opening and long-press selection.
            MouseArea {
                z: -1
                width: libraryFlickable.contentWidth
                height: Math.max(libraryFlickable.height,
                                 libraryFlickable.contentHeight)
                onClicked: {
                    if (root.selectedObjectId.length > 0)
                        root.clearSelection()
                }
            }
            contentHeight: contentColumn.implicitHeight + contentColumn.y + units.gu(2)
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
                                              ? "recovery" : "photos"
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
                            root.screen = "photos"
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
                        // Treat the keyboard's Enter/Done key like tapping Unlock.
                        onAccepted: root.unlockSelectedVault()
                    }
                    TextField {
                        id: recoveryField
                        Layout.fillWidth: true
                        visible: root.useRecoveryKey
                        placeholderText: i18n.tr("64-character recovery key")
                        inputMethodHints: Qt.ImhNoPredictiveText
                        onAccepted: root.unlockSelectedVault()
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

                Pages.Photos {
                    Layout.fillWidth: true
                    selectedObjectId: root.selectedObjectId
                    selectedObjectType: root.selectedObjectType
                    onObjectSelected: root.selectObject(objectType, objectId, objectName)
                    visible: root.screen === "photos"
                    folders: root.foldersForCurrentLocation()
                    allFolders: VaultManager.folders
                    currentFolderId: root.currentFolderId
                    currentFolderName: root.currentFolderName
                    onFolderOpened: root.openFolder(folderId, folderName)
                    onCreateFolderRequested: root.createFolder(folderName, parentFolderId)
                    onDeleteFolderRequested: root.requestFolderDeletion(folderId, folderName)
                    onMoveRequested: root.requestFileMove(fileId)
                    files: root.filesForPage("photos")
                    importMessage: root.importMessage
                    onDeleteRequested: root.requestFileDeletion(fileId, fileName)
                }
                Pages.Videos {
                    Layout.fillWidth: true
                    selectedObjectId: root.selectedObjectId
                    selectedObjectType: root.selectedObjectType
                    onObjectSelected: root.selectObject(objectType, objectId, objectName)
                    visible: root.screen === "videos"
                    folders: root.foldersForCurrentLocation()
                    allFolders: VaultManager.folders
                    currentFolderId: root.currentFolderId
                    currentFolderName: root.currentFolderName
                    onFolderOpened: root.openFolder(folderId, folderName)
                    onCreateFolderRequested: root.createFolder(folderName, parentFolderId)
                    onDeleteFolderRequested: root.requestFolderDeletion(folderId, folderName)
                    onMoveRequested: root.requestFileMove(fileId)
                    files: root.filesForPage("videos")
                    importMessage: root.importMessage
                    onDeleteRequested: root.requestFileDeletion(fileId, fileName)
                }
                Pages.Files {
                    Layout.fillWidth: true
                    selectedObjectId: root.selectedObjectId
                    selectedObjectType: root.selectedObjectType
                    onObjectSelected: root.selectObject(objectType, objectId, objectName)
                    visible: root.screen === "files"
                    folders: root.foldersForCurrentLocation()
                    allFolders: VaultManager.folders
                    currentFolderId: root.currentFolderId
                    currentFolderName: root.currentFolderName
                    onFolderOpened: root.openFolder(folderId, folderName)
                    onCreateFolderRequested: root.createFolder(folderName, parentFolderId)
                    onDeleteFolderRequested: root.requestFolderDeletion(folderId, folderName)
                    onMoveRequested: root.requestFileMove(fileId)
                    files: root.filesForPage("files")
                    importMessage: root.importMessage
                    onDeleteRequested: root.requestFileDeletion(fileId, fileName)
                }
            }
        }

        // Persistent navigation is visible only while a vault is unlocked.
        Rectangle {
            id: libraryNavigation
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            height: units.gu(7)
            visible: root.screen === "photos" || root.screen === "videos" ||
                     root.screen === "files"
            color: theme.palette.normal.background
            border.width: 1
            border.color: theme.palette.normal.baseText

            Row {
                anchors.fill: parent
                spacing: 0

                Repeater {
                    model: [
                        { page: "photos", label: i18n.tr("Photos"), symbol: "▧" },
                        { page: "videos", label: i18n.tr("Videos"), symbol: "▶" },
                        { page: "files", label: i18n.tr("Files"), symbol: "▤" }
                    ]
                    delegate: AbstractButton {
                        width: parent.width / 3
                        height: parent.height
                        onClicked: root.openLibraryPage(modelData.page)
                        Column {
                            anchors.centerIn: parent
                            spacing: units.gu(0.3)
                            Label {
                                anchors.horizontalCenter: parent.horizontalCenter
                                text: modelData.symbol
                                font.pixelSize: units.gu(2.5)
                                color: root.screen === modelData.page
                                       ? theme.palette.normal.focus
                                       : theme.palette.normal.baseText
                            }
                            Label {
                                anchors.horizontalCenter: parent.horizontalCenter
                                text: modelData.label
                                fontSize: "x-small"
                                color: root.screen === modelData.page
                                       ? theme.palette.normal.focus
                                       : theme.palette.normal.baseText
                            }
                        }
                    }
                }
            }
        }
    }


    // C++ locks the vault as soon as the application becomes inactive.
    // Reflect that state immediately in the UI and discard transient inputs.
    Connections {
        target: VaultManager
        onUnlockedChanged: {
            if (!VaultManager.unlocked) {
                root.screen = "vaults"
                root.selectedVaultId = ""
                root.useRecoveryKey = false
                root.importMessage = ""
                root.currentFolderId = ""
                root.currentFolderName = ""
                root.folderHistory = []
                root.clearSelection()
                root.importFolderId = ""
                root.pendingMoveFileId = ""
                root.moveDialogObject = null
                root.pendingDeleteFileId = ""
                root.pendingDeleteFileName = ""
                root.activeTransfer = null
                passwordField.text = ""
                recoveryField.text = ""
                VaultManager.refreshVaults()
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
                // Keep the foreground exception until main.cpp observes
                // Stronghold returning to Active after Content Hub closes.
            } else if (root.activeTransfer.state === ContentTransfer.Charged) {
                var imported = 0
                var items = root.activeTransfer.items
                for (var i = 0; i < items.length; ++i) {
                    var item = items[i]
                    var itemName = item.name ? item.name : "Imported file"
                    var itemMime = item.mimeType ? item.mimeType : "application/octet-stream"
                    if (VaultManager.importFile(item.url.toString(),
                                                itemName, itemMime,
                                                root.importCategory,
                                                root.importFolderId)) {
                        imported++
                    }
                }
                root.importFolderId = ""
                root.importMessage = imported > 0
                    ? i18n.tr("Successfully imported") + " " + imported
                      + " " + i18n.tr("file(s). Originals were left unchanged.")
                    : VaultManager.lastError
                root.activeTransfer = null
            } else if (root.activeTransfer.state === ContentTransfer.Aborted) {
                // The lifecycle controller clears the exception on return
                // to the foreground (or after its bounded timeout).
                root.importFolderId = ""
                root.importMessage = i18n.tr("Import cancelled.")
                root.activeTransfer = null
            }
        }
    }

    // Folder creation is launched from the header folder-plus action.
    Component {
        id: folderCreationDialogComponent

        Dialog {
            id: folderCreationDialog
            title: i18n.tr("Create folder")
            text: root.currentFolderName.length > 0
                  ? i18n.tr("Create a folder inside") + " " + root.currentFolderName
                  : i18n.tr("Create a folder in the vault root.")

            function submitFolder() {
                // Commit any input-method pre-edit text before reading the field.
                Qt.inputMethod.commit()
                folderNameField.focus = false
                var enteredName = folderNameField.text.trim()
                if (enteredName.length === 0)
                    return
                root.createFolder(enteredName, root.currentFolderId)
                folderNameField.text = ""
                root.folderCreationDialogObject = null
                PopupUtils.close(folderCreationDialog)
            }

            TextField {
                id: folderNameField
                width: parent.width
                placeholderText: i18n.tr("Folder name")
                maximumLength: 255
                inputMethodHints: Qt.ImhNoPredictiveText
                onAccepted: folderCreationDialog.submitFolder()
            }
            Button {
                width: parent.width
                text: i18n.tr("Create")
                // The final character may still be input-method pre-edit text.
                enabled: folderNameField.text.trim().length > 0 ||
                         folderNameField.inputMethodComposing
                onClicked: folderCreationDialog.submitFolder()
            }
            Button {
                width: parent.width
                text: i18n.tr("Cancel")
                onClicked: {
                    folderNameField.text = ""
                    root.folderCreationDialogObject = null
                    PopupUtils.close(folderCreationDialog)
                }
            }
            Component.onCompleted: folderNameField.forceActiveFocus()
            Component.onDestruction: root.folderCreationDialogObject = null
        }
    }

    // Folder deletion is confirmed and is limited to empty folders.
    Component {
        id: folderDeletionDialogComponent

        Dialog {
            id: folderDeletionDialog
            title: i18n.tr("Delete folder?")
            text: i18n.tr("Delete") + " \"" + root.pendingDeleteFolderName + "\"? " +
                  i18n.tr("Only empty folders can be deleted. Move or delete their files and remove subfolders first.")

            Label {
                width: parent.width
                wrapMode: Text.WordWrap
                visible: VaultManager.lastError.length > 0
                text: VaultManager.lastError
                color: theme.palette.normal.negative
            }
            Button {
                width: parent.width
                text: i18n.tr("Cancel")
                onClicked: {
                    root.pendingDeleteFolderId = ""
                    root.pendingDeleteFolderName = ""
                    root.folderDeletionDialogObject = null
                    PopupUtils.close(folderDeletionDialog)
                }
            }
            Button {
                width: parent.width
                text: i18n.tr("Delete folder")
                color: theme.palette.normal.negative
                onClicked: {
                    if (VaultManager.removeFolder(root.pendingDeleteFolderId)) {
                        root.importMessage = i18n.tr("Folder deleted.")
                        root.clearSelection()
                        root.pendingDeleteFolderId = ""
                        root.pendingDeleteFolderName = ""
                        root.folderDeletionDialogObject = null
                        PopupUtils.close(folderDeletionDialog)
                    }
                }
            }
            Component.onDestruction: {
                root.pendingDeleteFolderId = ""
                root.pendingDeleteFolderName = ""
                root.folderDeletionDialogObject = null
            }
        }
    }

    // Files and folders share one destination picker. Moving a folder
    // changes its parent metadata; its descendants and contents move with it.
    Component {
        id: fileMoveDialogComponent

        Dialog {
            id: fileMoveDialog
            title: root.pendingMoveObjectType === "folder"
                   ? i18n.tr("Move folder") : i18n.tr("Move file")
            text: root.pendingMoveObjectType === "folder"
                  ? i18n.tr("Choose a new parent folder. All nested folders and files will move with it.")
                  : i18n.tr("Choose a destination folder. The file remains encrypted in the vault.")

            Label {
                width: parent.width
                visible: VaultManager.lastError.length > 0
                wrapMode: Text.WordWrap
                text: VaultManager.lastError
                color: theme.palette.normal.negative
            }

            Button {
                width: parent.width
                text: i18n.tr("Vault root")
                onClicked: {
                    var moved = root.pendingMoveObjectType === "folder"
                            ? VaultManager.moveFolderToFolder(root.pendingMoveFolderId, "")
                            : VaultManager.moveFileToFolder(root.pendingMoveFileId, "")
                    if (moved) {
                        root.importMessage = root.pendingMoveObjectType === "folder"
                                ? i18n.tr("Folder moved.") : i18n.tr("File moved.")
                        root.clearSelection()
                        root.pendingMoveFileId = ""
                        root.pendingMoveFolderId = ""
                        root.moveDialogObject = null
                        PopupUtils.close(fileMoveDialog)
                    }
                }
            }
            ListView {
                width: parent.width
                height: Math.min(contentHeight, units.gu(40))
                clip: true
                model: VaultManager.folders
                delegate: Button {
                    width: ListView.view.width
                    text: root.folderPath(modelData.id)
                    visible: root.pendingMoveObjectType !== "folder" ||
                             (modelData.id !== root.pendingMoveFolderId &&
                              root.folderPath(modelData.id).indexOf(
                                  root.folderPath(root.pendingMoveFolderId) + " / ") !== 0)
                    onClicked: {
                        var moved = root.pendingMoveObjectType === "folder"
                                ? VaultManager.moveFolderToFolder(root.pendingMoveFolderId, modelData.id)
                                : VaultManager.moveFileToFolder(root.pendingMoveFileId, modelData.id)
                        if (moved) {
                            root.importMessage = root.pendingMoveObjectType === "folder"
                                    ? i18n.tr("Folder moved.") : i18n.tr("File moved.")
                            root.clearSelection()
                            root.pendingMoveFileId = ""
                            root.pendingMoveFolderId = ""
                            root.moveDialogObject = null
                            PopupUtils.close(fileMoveDialog)
                        }
                    }
                }
            }
            Button {
                width: parent.width
                text: i18n.tr("Cancel")
                onClicked: {
                    root.pendingMoveFileId = ""
                    root.pendingMoveFolderId = ""
                    root.moveDialogObject = null
                    PopupUtils.close(fileMoveDialog)
                }
            }
            Component.onDestruction: {
                root.pendingMoveFileId = ""
                root.pendingMoveFolderId = ""
                root.pendingMoveObjectType = "file"
                root.moveDialogObject = null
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
                        root.clearSelection()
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
