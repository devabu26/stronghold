/*
 * Stronghold application landing and navigation controller.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import QtQuick 2.7
import QtMultimedia 5.0
import Lomiri.Components 1.3
import Lomiri.Components.Popups 1.3
import QtQuick.Layouts 1.3
import Ubuntu.Content 0.1
import "Pages" as Pages
import "Components" as Components

MainView {
    id: root

    // VideoOutput in QtMultimedia 5.0 has no window-change signal; observe
    // the containing Item instead and report the preview surface transition.
    onWindowChanged: {
        if (previewVideoOutput)
            VaultManager.recordVideoSurfaceEvent(
                "preview", "window", previewVideoOutput.visible,
                previewVideoOutput.width, previewVideoOutput.height,
                window !== null)
    }
    objectName: "mainView"
    applicationName: "stronghold.madabu"

    width: units.gu(45)
    height: units.gu(75)

    property string screen: "vaults"
    property string selectedVaultId: ""

    /** Return the saved public header colour for a vault, or cyan by default. */
    function vaultHeaderColor(vaultId) {
        var index = VaultManager.availableVaultIds.indexOf(vaultId)
        return index >= 0 && index < VaultManager.availableVaultColors.length
                ? VaultManager.availableVaultColors[index] : "#00BCD4"
    }

    /** Identify screens that belong to the currently unlocked vault. */
    function isVaultContentScreen() {
        return VaultManager.unlocked &&
                (root.screen === "all" || root.screen === "photos" ||
                 root.screen === "videos" || root.screen === "files")
    }

    function activeVaultHeaderColor() {
        return root.vaultHeaderColor(VaultManager.activeVaultId)
    }
    // The accent starts at the saved vault colour and settles into a dark tint.
    property color vaultHeaderAccentColor: "#00BCD4"

    // Fade the vault accent into its subdued tint over ten seconds.
    ColorAnimation {
        id: vaultHeaderFadeAnimation
        target: root
        property: "vaultHeaderAccentColor"
        duration: 10000
        easing.type: Easing.Linear
    }
    property string pendingRenameVaultId: ""
    property string pendingRenameVaultName: ""
    property string vaultRenameMessage: ""
    property var vaultRenameDialogObject: null
    property string pendingColourVaultId: ""
    property string colourPickerMessage: ""
    property var colourPickerDialogObject: null
    property string pendingFolderColourId: ""
    property string folderColourMessage: ""
    property var folderColourDialogObject: null
    property string pendingArchiveFolderId: ""
    property string pendingArchiveFolderName: ""
    property var folderArchiveDialogObject: null
    // Fixed, safe palette: only these opaque colours can be saved as metadata.
    property var vaultHeaderPalette: ["#00BCD4", "#2196F3", "#3F51B5",
        "#673AB7", "#E91E63", "#F44336", "#FF9800", "#4CAF50", "#607D8B"]
    property bool useRecoveryKey: false
    property string pendingDeleteVaultId: ""
    property var deletionDialogObject: null
    property var activeTransfer: null
    property bool activeTransferHandled: false
    property bool pendingImportRestart: false
    // Prevent the Collected state signal from finalizing files while queued
    // imports still need access to Content Hub's cached source files.
    property bool processingTransferItems: false
    property bool transferCollectedPending: false
    // Preserve Content Hub's cached source files until each asynchronous
    // encrypted import and its integrity verification has completed.
    property var pendingFileImportQueue: []
    property int pendingFileImportIndex: 0
    property int pendingFileImportCount: 0
    property int pendingFileImportFailures: 0
    property string pendingFileImportError: ""
    property bool startingQueuedFileImport: false
    property bool contentPickerVisible: false
    property bool contentPickerIsExport: false
    property var pendingExportItems: []
    // Keep an export alive until Stronghold returns to the foreground. Content Hub
    // may report Collected before File Manager has finished its save operation.
    property bool exportCollectedWaitingForReturn: false
    property int requestedContentType: ContentType.Documents
    property string importCategory: "Documents"
    property string importMessage: ""
    property string errorNotificationText: ""
    property bool errorNotificationFading: false
    property string currentFolderId: ""
    property string currentFolderName: ""
    property var folderHistory: []
    // Search is limited to the currently displayed vault location and category.
    property bool librarySearchVisible: false
    property string librarySearchText: ""
    // Searches stay in the current folder unless the user opts into descendants.
    property bool librarySearchRecursive: false
    property string importFolderId: ""
    property bool folderArchiveImport: false
    property string activeVideoFileId: ""
    property string pendingVideoStartFileId: ""
    property string pendingVideoPreviewFileId: ""
    property string pendingMoveFileId: ""
    property string pendingMoveFolderId: ""
    property string pendingMoveObjectType: "file"
    property var moveDialogObject: null
    property string pendingDeleteFileId: ""
    property string pendingDeleteFileName: ""
    property string pendingRenameFileId: ""
    property string pendingRenameFileName: ""
    property string pendingRenameFolderId: ""
    property string pendingRenameFolderName: ""
    property string folderRenameMessage: ""
    property var folderRenameDialogObject: null
    property var renameFileDialogObject: null
    property var fileDeletionDialogObject: null
    property var folderCreationDialogObject: null
    property string pendingDeleteFolderId: ""
    property string pendingDeleteFolderName: ""
    property var folderDeletionDialogObject: null
    property string selectedObjectType: ""
    property string selectedObjectId: ""
    property string selectedObjectName: ""
    property var selectedObjects: []
    property var pendingMoveObjects: []
    property var pendingDeleteObjects: []

    // Error notifications fade away, but every new failure restarts the timer.
    Timer {
        id: errorNotificationTimer
        interval: 4500
        repeat: false
        onTriggered: {
            root.errorNotificationFading = true
            errorNotificationClearTimer.restart()
        }
    }

    Timer {
        id: errorNotificationClearTimer
        interval: 350
        repeat: false
        onTriggered: root.errorNotificationText = ""
    }

    // Reattach the preview VideoOutput after the full-screen viewer has
    // closed. The close callback runs before Qt Quick has necessarily applied
    // the visibility binding that restores the preview player's surface.
    Timer {
        id: videoPreviewStartTimer
        interval: 250
        repeat: false
        onTriggered: {
            var fileId = root.pendingVideoPreviewFileId
            root.pendingVideoPreviewFileId = ""
            if (fileId.length === 0 || !VaultManager.unlocked || videoViewer.opened)
                return
            VaultManager.requestVideoPreview(fileId)
        }
    }

    // Content Hub must be launched after Lomiri has finished dismissing the
    // folder-creation popup; Qt.callLater alone can run during its exit animation.
    Timer {
        id: folderImportLaunchTimer
        interval: 700
        repeat: false
        onTriggered: root.requestFolderImport()
    }

    // Start the next Content Hub item only after the previous file's
    // background integrity verification has completed.
    Timer {
        id: queuedFileImportTimer
        interval: 120
        repeat: false
        onTriggered: root.importNextQueuedFile()
    }

    // Force a fresh property-change notification even when the same text is
    // reported twice in a row. This restarts the status banner's fade timer.
    function showImportMessage(message) {
        root.importMessage = ""
        Qt.callLater(function() {
            root.importMessage = message
        })
    }

    /** Show a transient error, restarting even when the message is identical. */
    function showErrorNotification(message) {
        if (!message || message.length === 0)
            return
        errorNotificationTimer.stop()
        errorNotificationClearTimer.stop()
        errorNotificationFading = false
        errorNotificationText = ""
        Qt.callLater(function() {
            root.errorNotificationText = message
            errorNotificationTimer.restart()
        })
    }

    /** Identify videos using the vault's authenticated category as well as MIME metadata.
     * Older imports may have a generic MIME type even though their stored category
     * is Videos; routing those items to the image viewer prevents playback starting.
     */
    function isVideoFile(fileId, mimeType) {
        if (mimeType && mimeType.toLowerCase().indexOf("video/") === 0)
            return true
        for (var i = 0; i < VaultManager.files.length; ++i) {
            var item = VaultManager.files[i]
            if (item.id === fileId)
                return String(item.category || "").toLowerCase() === "videos"
        }
        return false
    }

    function openImage(fileId, fileName, mimeType) {
        if (!VaultManager.unlocked || imageViewer.opened)
            return
        var dataUrl = VaultManager.viewImage(fileId)
        if (!dataUrl || dataUrl.length === 0) {
            showImportMessage(VaultManager.lastError.length > 0
                    ? VaultManager.lastError : i18n.tr("Could not open this image."))
            return
        }
        imageViewer.fileName = fileName
        imageViewer.imageDataUrl = dataUrl
        imageViewer.resetView()
        imageViewer.opened = true
    }

    function closeImageViewer() {
        imageViewer.opened = false
        imageViewer.imageDataUrl = ""
        imageViewer.fileName = ""
        imageViewer.resetView()
    }

    function openVideo(fileId, fileName) {
        if (!VaultManager.unlocked || imageViewer.opened || videoViewer.opened)
            return

        // A newly opened video takes priority over a poster request waiting
        // for the previous viewer's close transition to finish.
        videoPreviewStartTimer.stop()
        pendingVideoPreviewFileId = ""

        // Show the viewer first so its VideoOutput creates the MediaHub
        // surface before playback is requested.
        activeVideoFileId = fileId
        pendingVideoStartFileId = fileId
        videoViewer.fileName = fileName
        videoViewer.opened = true
    }

    function closeVideoViewer() {
        pendingVideoStartFileId = ""
        videoViewer.opened = false
        videoViewer.fileName = ""
        VaultManager.stopVideoPlayback()

        // Defer poster extraction until the preview VideoOutput's visibility
        // binding has reattached its MediaHub surface after viewer dismissal.
        videoPreviewStartTimer.stop()
        pendingVideoPreviewFileId =
                VaultManager.unlocked ? activeVideoFileId : ""
        if (pendingVideoPreviewFileId.length > 0)
            videoPreviewStartTimer.restart()
        activeVideoFileId = ""
    }



    function isTextDocument(fileName, mimeType) {
        var lowerName = fileName.toLowerCase()
        var suffix = lowerName.indexOf(".") >= 0
                ? lowerName.substring(lowerName.lastIndexOf(".") + 1) : ""
        var supported = ["txt", "text", "log", "md", "markdown", "csv", "tsv",
                         "json", "xml", "yaml", "yml", "ini", "conf", "cfg",
                         "html", "htm", "css", "js", "qml", "sh", "py", "c",
                         "h", "cpp", "hpp", "rs", "sql", "toml"]
        return (mimeType && mimeType.toLowerCase().indexOf("text/") === 0) ||
               supported.indexOf(suffix) >= 0
    }

    function openTextFile(fileId, fileName) {
        if (!VaultManager.unlocked || textViewer.opened ||
                imageViewer.opened || videoViewer.opened || pdfViewer.opened)
            return
        var pages = VaultManager.openTextDocument(fileId)
        if (pages <= 0) {
            showImportMessage(VaultManager.lastError.length > 0
                    ? VaultManager.lastError : i18n.tr("Could not open this text document."))
            return
        }
        textViewer.fileName = fileName
        textViewer.pageCount = pages
        textViewer.currentPage = 0
        textViewer.pageImageUrl = VaultManager.renderTextPage(0)
        if (textViewer.pageImageUrl.length === 0) {
            VaultManager.closeTextDocument()
            showImportMessage(VaultManager.lastError.length > 0
                    ? VaultManager.lastError : i18n.tr("Could not render this text page."))
            return
        }
        textViewer.opened = true
    }

    function closeTextFile() {
        textViewer.opened = false
        textViewer.pageImageUrl = ""
        textViewer.fileName = ""
        textViewer.pageCount = 0
        textViewer.currentPage = 0
        VaultManager.closeTextDocument()
    }

    function showTextPage(pageNumber) {
        if (!textViewer.opened || pageNumber < 0 ||
                pageNumber >= textViewer.pageCount)
            return
        var rendered = VaultManager.renderTextPage(pageNumber)
        if (rendered.length === 0) {
            showImportMessage(VaultManager.lastError.length > 0
                    ? VaultManager.lastError : i18n.tr("Could not render this text page."))
            return
        }
        textViewer.pageImageUrl = ""
        textViewer.currentPage = pageNumber
        textViewer.pageImageUrl = rendered
    }

    function openPdf(fileId, fileName) {
        if (!VaultManager.unlocked || pdfViewer.opened ||
                imageViewer.opened || videoViewer.opened)
            return
        var pages = VaultManager.openPdf(fileId)
        if (pages <= 0) {
            showImportMessage(VaultManager.lastError.length > 0
                    ? VaultManager.lastError : i18n.tr("Could not open this PDF."))
            return
        }
        pdfViewer.resetView()
        pdfViewer.fileName = fileName
        pdfViewer.pageCount = pages
        pdfViewer.currentPage = 0
        // Pre-render at 2.5x while opening so the common double-tap zoom
        // is already sharp. The renderer retains its existing pixel and
        // dimension limits; larger zoom levels can request a sharper raster.
        pdfViewer.pageImageUrl = VaultManager.renderPdfPage(0, 2.5)
        if (pdfViewer.pageImageUrl.length === 0) {
            VaultManager.closePdf()
            showImportMessage(VaultManager.lastError.length > 0
                    ? VaultManager.lastError : i18n.tr("Could not render this PDF page."))
            return
        }
        pdfViewer.opened = true
    }

    function closePdfViewer() {
        pdfViewer.opened = false
        pdfViewer.pageImageUrl = ""
        pdfViewer.fileName = ""
        pdfViewer.pageCount = 0
        pdfViewer.currentPage = 0
        VaultManager.closePdf()
    }

    function showPdfPage(pageNumber) {
        if (!pdfViewer.opened || pageNumber < 0 ||
                pageNumber >= pdfViewer.pageCount)
            return
        // Keep page changes consistent with the first page: load a
        // zoom-ready raster before displaying the new page.
        var rendered = VaultManager.renderPdfPage(pageNumber, 2.5)
        if (rendered.length === 0) {
            showImportMessage(VaultManager.lastError.length > 0
                    ? VaultManager.lastError : i18n.tr("Could not render this PDF page."))
            return
        }
        pdfViewer.resetView()
        pdfViewer.pageImageUrl = ""
        pdfViewer.currentPage = pageNumber
        pdfViewer.pageImageUrl = rendered
    }

    /** Collapse the search field when the user moves on to other content. */
    function minimizeLibrarySearch() {
        if (!root.librarySearchVisible)
            return
        root.librarySearchVisible = false
        root.librarySearchText = ""
        root.librarySearchRecursive = false
    }

    function showVaults() {
        root.clearSelection()
        root.librarySearchText = ""
        root.librarySearchVisible = false
        screen = "vaults"
        selectedVaultId = ""
        useRecoveryKey = false
        passwordField.text = ""
        recoveryField.text = ""
        VaultManager.refreshVaults()
    }

    /** Open the display-name editor for the currently selected locked vault. */
    function requestVaultRename() {
        if (root.selectedVaultId === "")
            return
        var vaultIndex = VaultManager.availableVaultIds.indexOf(root.selectedVaultId)
        if (vaultIndex < 0)
            return
        root.pendingRenameVaultId = root.selectedVaultId
        root.pendingRenameVaultName = vaultIndex < VaultManager.availableVaultNames.length
                ? VaultManager.availableVaultNames[vaultIndex] : i18n.tr("Unnamed vault")
        root.vaultRenameMessage = ""
        root.vaultRenameDialogObject = PopupUtils.open(vaultRenameDialogComponent)
    }

    /** Open the colour picker for the selected locked vault. */
    function requestVaultColourChange() {
        if (root.selectedVaultId === "")
            return
        root.pendingColourVaultId = root.selectedVaultId
        root.colourPickerMessage = ""
        root.colourPickerDialogObject = PopupUtils.open(vaultColourDialogComponent)
    }

    /** Show the credential screen for the selected vault. */
    function showVaultUnlockScreen() {
        if (root.selectedVaultId === "")
            return
        root.useRecoveryKey = false
        passwordField.text = ""
        recoveryField.text = ""
        root.screen = "unlock"
    }

    function requestVaultDeletion(vaultId) {
        if (VaultManager.beginVaultDeletion(vaultId)) {
            if (root.selectedVaultId === vaultId)
                root.selectedVaultId = ""
            pendingDeleteVaultId = vaultId
            deletionDialogObject = PopupUtils.open(deletionDialogComponent)
        }
    }

    function categoryForPage(page) {
        if (page === "all") return "All"
        return page === "photos" ? "Photos"
             : page === "videos" ? "Videos" : "Documents"
    }

    function categoryForFolder(folderId) {
        if (!folderId || folderId.length === 0)
            return "All"
        var allFolders = VaultManager.folders
        for (var i = 0; i < allFolders.length; ++i) {
            if (allFolders[i].id === folderId)
                return allFolders[i].category
        }
        return "All"
    }

    /** Filter files by category and, during search, include every descendant folder. */
    function filesForPage(page) {
        var category = page === "all"
                ? root.categoryForFolder(root.currentFolderId)
                : root.categoryForPage(page)
        var matching = []
        var allFiles = VaultManager.files
        var query = root.librarySearchText.trim().toLowerCase()
        for (var i = 0; i < allFiles.length; ++i) {
            var file = allFiles[i]
            var inLocation = file.folderId === root.currentFolderId
            if (query.length > 0 && root.librarySearchRecursive) {
                // Recursive searches include descendants of the current folder.
                // A non-recursive search remains limited to the current folder.
                inLocation = root.currentFolderId.length === 0 ||
                        root.isFolderWithin(file.folderId, root.currentFolderId)
            }
            if (!inLocation ||
                    (category !== "All" && file.category !== category))
                continue
            if (query.length > 0 &&
                    String(file.name || "").toLowerCase().indexOf(query) < 0)
                continue
            matching.push(file)
        }
        return matching
    }

    /** Show matching folders at any depth below the current search location. */
    function foldersForCurrentLocation() {
        var matching = []
        var allFolders = VaultManager.folders
        var category = root.categoryForPage(root.screen)
        var query = root.librarySearchText.trim().toLowerCase()
        for (var i = 0; i < allFolders.length; ++i) {
            var folder = allFolders[i]
            var inLocation = folder.parentId === root.currentFolderId
            if (query.length > 0 && root.librarySearchRecursive) {
                inLocation = root.currentFolderId.length === 0 ||
                        root.isFolderWithin(folder.id, root.currentFolderId)
            }
            if (inLocation &&
                    (category === "All" ||
                     folder.category === category ||
                     folder.category === "All") &&
                    (query.length === 0 ||
                     String(folder.name || "").toLowerCase().indexOf(query) >= 0))
                matching.push(folder)
        }
        return matching
    }

    function openFolder(folderId, folderName) {
        var next = root.folderHistory.slice(0)
        if (root.librarySearchText.trim().length > 0) {
            // Search results can point several levels below the current
            // folder. Rebuild those intermediate Back destinations first.
            var ancestors = []
            var allFolders = VaultManager.folders
            var parentId = ""
            for (var i = 0; i < allFolders.length; ++i) {
                if (allFolders[i].id === folderId) {
                    parentId = allFolders[i].parentId
                    break
                }
            }
            while (parentId.length > 0 &&
                    parentId !== root.currentFolderId) {
                var parentFolder = null
                for (var j = 0; j < allFolders.length; ++j) {
                    if (allFolders[j].id === parentId) {
                        parentFolder = allFolders[j]
                        break
                    }
                }
                if (!parentFolder)
                    break
                ancestors.push(parentFolder)
                parentId = parentFolder.parentId
            }
            next.push({ id: root.currentFolderId, name: root.currentFolderName })
            for (var k = ancestors.length - 1; k >= 0; --k)
                next.push({ id: ancestors[k].id, name: ancestors[k].name })
        } else {
            next.push({ id: root.currentFolderId, name: root.currentFolderName })
        }
        root.folderHistory = next
        root.clearSelection()
        root.librarySearchText = ""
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
        root.librarySearchText = ""
        var next = root.folderHistory.slice(0)
        var previous = next.pop()
        root.folderHistory = next
        root.currentFolderId = previous.id
        root.currentFolderName = previous.name
    }

    function createFolder(name, parentId) {
        if (VaultManager.createFolder(name, parentId, root.categoryForPage(root.screen)))
            root.showImportMessage(i18n.tr("Folder created."))
        else
            root.showImportMessage(VaultManager.lastError)
    }

    /**
     * Import Content Hub files sequentially. VaultManager deliberately allows
     * only one import at a time while its complete-vault verification runs in
     * the background, so retain the provider cache until the queue is drained.
     */
    function importNextQueuedFile() {
        if (root.pendingFileImportIndex >= root.pendingFileImportQueue.length) {
            var imported = root.pendingFileImportCount
            var failed = root.pendingFileImportFailures
            var failure = root.pendingFileImportError
            root.pendingFileImportQueue = []
            root.pendingFileImportIndex = 0
            root.pendingFileImportCount = 0
            root.pendingFileImportFailures = 0
            root.pendingFileImportError = ""
            root.processingTransferItems = false

            if (failed > 0) {
                root.showImportMessage(imported > 0
                    ? i18n.tr("Imported") + " " + imported + " " +
                      i18n.tr("file(s);") + " " + failed + " " +
                      i18n.tr("failed.") + " " + failure
                    : failure)
            } else {
                root.showImportMessage(i18n.tr("Successfully imported") + " " +
                    imported + " " + i18n.tr("file(s). Originals were left unchanged."))
            }

            if (root.transferCollectedPending ||
                    (root.activeTransfer &&
                     root.activeTransfer.state === ContentTransfer.Collected)) {
                root.finishContentTransfer(root.activeTransfer)
            }
            return
        }

        var item = root.pendingFileImportQueue[root.pendingFileImportIndex]
        // importFile may emit its final progress notification synchronously
        // on an early error. Suppress the queue listener during this call so
        // the same failed item is not counted twice.
        root.startingQueuedFileImport = true
        var accepted = VaultManager.importFile(item.url, item.name, item.mimeType,
                                               item.category, item.folderId)
        root.startingQueuedFileImport = false
        if (accepted) {
            root.pendingFileImportCount++
            root.pendingFileImportIndex++
            // The next item is scheduled by onImportProgressChanged once
            // verification ends and importInProgress becomes false.
            return
        }

        root.pendingFileImportFailures++
        if (root.pendingFileImportError.length === 0)
            root.pendingFileImportError = VaultManager.lastError
        root.pendingFileImportIndex++
        queuedFileImportTimer.start()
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

    /**
     * Show the system Content Hub provider chooser.
     *
     * ContentPeer.request() only requests the default provider. The picker is
     * required when the user must choose an app such as File Manager.
     */
    function openContentPicker(contentType, isExport) {
        requestedContentType = contentType
        contentPickerIsExport = isExport === true
        contentPickerVisible = true
        VaultManager.setExternalTransferActive(true)
    }

    /**
     * Open the system provider chooser for a normal single-file import.
     * ContentPeer.request() alone only contacts the default provider and does
     * not show a chooser, so all '+' imports use ContentPeerPicker.
     */
    function requestImport() {
        if (activeTransfer !== null && activeTransfer !== undefined) {
            // A second '+' tap aborts the current hand-off. The replacement
            // picker is opened only after Content Hub confirms cancellation.
            pendingImportRestart = true
            if (activeTransfer.state === ContentTransfer.Collected) {
                if (!processingTransferItems)
                    finishContentTransfer(activeTransfer)
                return
            }
            if (activeTransfer.state === ContentTransfer.Finalized) {
                activeTransfer = null
                activeTransferHandled = false
                pendingImportRestart = false
                Qt.callLater(function() { root.requestImport() })
                return
            }
            activeTransfer.state = ContentTransfer.Aborted
            return
        }

        importFolderId = currentFolderId
        folderArchiveImport = false
        if (screen === "photos") {
            importCategory = "Photos"
            openContentPicker(ContentType.Pictures)
        } else if (screen === "videos") {
            importCategory = "Videos"
            openContentPicker(ContentType.Videos)
        } else {
            importCategory = "Documents"
            openContentPicker(ContentType.Documents)
        }
    }

    /** Request a ZIP archive through Content Hub for folder-tree import. */
    function requestFolderImport() {
        if (activeTransfer !== null && activeTransfer !== undefined) {
            showImportMessage(i18n.tr("Finish the current import before starting a ZIP import."))
            return
        }
        importFolderId = currentFolderId
        importCategory = screen === "all"
                ? categoryForFolder(currentFolderId)
                : categoryForPage(screen)
        folderArchiveImport = true
        openContentPicker(ContentType.Documents)
    }

    /**
     * Start a transfer from the provider selected in ContentPeerPicker.
     * The picker exposes the selected ContentPeer through its peer property.
     */
    function startContentTransfer(peer) {
        if (peer) {
            // File Manager and other destination peers commonly accept a
            // single exported item. Request multiple-item handling only when
            // the user actually selected more than one file.
            peer.selectionType = contentPickerIsExport
                    ? (pendingExportItems.length > 1
                       ? ContentTransfer.Multiple : ContentTransfer.Single)
                    : ContentTransfer.Single
        }
        activeTransferHandled = false
        processingTransferItems = false
        transferCollectedPending = false
        // Request the transfer while the selected peer and picker are still
        // active. Astro follows this order: request first, dismiss the picker
        // second. Hiding the picker first can interrupt provider hand-off.
        activeTransfer = peer ? peer.request() : null
        contentPickerVisible = false
        if (!activeTransfer) {
            folderArchiveImport = false
            importFolderId = ""
            if (contentPickerIsExport) {
                VaultManager.cleanupContentHubExports()
                pendingExportItems = []
            }
            contentPickerIsExport = false
            VaultManager.setExternalTransferActive(false)
            showImportMessage(i18n.tr("Could not start the Content Hub transfer."))
            return
        }
        handleContentTransferState(activeTransfer, false)
    }

    /**
     * Finalize only after VaultManager has finished reading the provider's
     * temporary file. Clear the QML reference before finalize() emits another
     * stateChanged signal, preventing re-entrant cleanup.
     */
    function finishContentTransfer(transfer) {
        if (!transfer || transfer !== activeTransfer)
            return
        exportCollectedWaitingForReturn = false
        activeTransfer = null
        activeTransferHandled = false
        processingTransferItems = false
        transferCollectedPending = false
        importFolderId = ""
        folderArchiveImport = false
        if (contentPickerIsExport) {
            showImportMessage(i18n.tr("%1 file(s) exported.").arg(pendingExportItems.length))
            VaultManager.cleanupContentHubExports()
            pendingExportItems = []
            contentPickerIsExport = false
        }
        VaultManager.setExternalTransferActive(false)
        if (transfer.state !== ContentTransfer.Finalized)
            transfer.finalize()
        if (pendingImportRestart) {
            pendingImportRestart = false
            Qt.callLater(function() { root.requestImport() })
        }
    }

    /**
     * Process each completed transfer once. Reading transfer.items changes
     * the state to Collected; defer finalization until every item has been
     * encrypted so the Content Hub cache remains readable throughout import.
     */
    function handleContentTransferState(transfer, stateChanged) {
        if (!transfer || transfer !== activeTransfer)
            return

        // Follow Astro's Content Hub contract: only an actual outgoing
        // transfer may be charged with Stronghold's staged export files.
        // Checking direction prevents an incoming transfer from being
        // mistaken for an export merely because the picker was dismissed.
        if (transfer.direction === ContentTransfer.Export &&
                !activeTransferHandled &&
                transfer.state === ContentTransfer.InProgress) {
            var exportContentItems = []
            for (var exportIndex = 0;
                    exportIndex < pendingExportItems.length; ++exportIndex) {
                var stagedItem = pendingExportItems[exportIndex]
                exportContentItems.push(exportContentItemComponent.createObject(
                    root, { "url": stagedItem.url }))
            }
            if (exportContentItems.length === 0) {
                showImportMessage(i18n.tr("There are no files ready to export."))
                transfer.state = ContentTransfer.Aborted
                return
            }
            // Mark this as an outgoing transfer so the Charged signal
            // cannot enter the incoming-file import handler below.
            activeTransferHandled = true
            transfer.items = exportContentItems
            transfer.state = ContentTransfer.Charged
            return
        }

        if (transfer.state === ContentTransfer.Collected) {
            if (processingTransferItems) {
                transferCollectedPending = true
                return
            }
            // Do not remove the staged plaintext file or clear the background
            // lock exemption while File Manager is still saving it. Keep both
            // alive until Stronghold is active again.
            if (contentPickerIsExport &&
                    Qt.application.state !== Qt.ApplicationActive) {
                exportCollectedWaitingForReturn = true
                return
            }
            finishContentTransfer(transfer)
            return
        }

        // Incoming files are available only on an Import transfer. Keep
        // export delivery out of the import queue even if the provider emits
        // additional state notifications after it has been charged.
        if (transfer.direction === ContentTransfer.Import &&
                transfer.state === ContentTransfer.Charged) {
            if (activeTransferHandled)
                return
            activeTransferHandled = true
            processingTransferItems = true

            var imported = 0
            var items = transfer.items
            if (root.folderArchiveImport) {
                if (items.length === 1 &&
                        VaultManager.importZipArchive(items[0].url.toString(),
                                                      root.importCategory,
                                                      root.importFolderId)) {
                    imported = 1
                }
                root.showImportMessage(imported > 0
                    ? i18n.tr("Folder imported successfully. The original ZIP was left unchanged.")
                    : (items.length === 1 ? VaultManager.lastError
                                           : i18n.tr("Choose one ZIP archive.")))
            } else {
                root.pendingFileImportQueue = []
                root.pendingFileImportIndex = 0
                root.pendingFileImportCount = 0
                root.pendingFileImportFailures = 0
                root.pendingFileImportError = ""
                for (var i = 0; i < items.length; ++i) {
                    var item = items[i]
                    root.pendingFileImportQueue.push({
                        url: item.url.toString(),
                        name: item.name ? item.name : "Imported file",
                        mimeType: item.mimeType ? item.mimeType : "application/octet-stream",
                        category: root.importCategory,
                        folderId: root.importFolderId
                    })
                }
                if (root.pendingFileImportQueue.length > 0) {
                    root.importNextQueuedFile()
                } else {
                    root.showImportMessage(i18n.tr("The provider returned no files."))
                    processingTransferItems = false
                }
            }

            if (root.folderArchiveImport) {
                processingTransferItems = false
                if (transferCollectedPending ||
                        transfer.state === ContentTransfer.Collected) {
                    finishContentTransfer(transfer)
                }
            }
        } else if (transfer.state === ContentTransfer.Aborted) {
            // Aborted may follow Charged when the user taps '+' again; it
            // must still release the hint and restart the requested picker.
            if (!stateChanged)
                return
            var abortedExport = root.contentPickerIsExport
            root.importFolderId = ""
            root.folderArchiveImport = false
            if (root.contentPickerIsExport) {
                VaultManager.cleanupContentHubExports()
                root.pendingExportItems = []
                root.contentPickerIsExport = false
            }
            root.activeTransfer = null
            root.activeTransferHandled = false
            root.processingTransferItems = false
            root.transferCollectedPending = false
            VaultManager.setExternalTransferActive(false)
            // Aborted transfers are terminal too; finalize releases any
            // provider-side temporary resources before a replacement starts.
            transfer.finalize()
            if (root.pendingImportRestart) {
                root.pendingImportRestart = false
                Qt.callLater(function() { root.requestImport() })
            } else {
                root.showImportMessage(abortedExport
                    ? i18n.tr("Export cancelled.")
                    : i18n.tr("Import cancelled."))
            }
        } else if (transfer.state === ContentTransfer.Finalized) {
            if (transfer === activeTransfer) {
                activeTransfer = null
                activeTransferHandled = false
                processingTransferItems = false
                transferCollectedPending = false
                importFolderId = ""
                folderArchiveImport = false
                if (contentPickerIsExport) {
                    VaultManager.cleanupContentHubExports()
                    pendingExportItems = []
                    contentPickerIsExport = false
                }
                VaultManager.setExternalTransferActive(false)
            }
            if (pendingImportRestart) {
                pendingImportRestart = false
                Qt.callLater(function() { root.requestImport() })
            }
        }
    }

    /** Handle cancellation from the Content Hub provider chooser. */
    function cancelContentPicker() {
        contentPickerVisible = false
        folderArchiveImport = false
        importFolderId = ""
        if (contentPickerIsExport) {
            VaultManager.cleanupContentHubExports()
            pendingExportItems = []
            contentPickerIsExport = false
        }
        VaultManager.setExternalTransferActive(false)
    }

    function openLibraryPage(page) {
        if (!VaultManager.unlocked)
            return
        importMessage = ""
        root.clearSelection()
        root.librarySearchText = ""
        root.librarySearchVisible = false
        // Each library category has its own folder navigation context.
        root.currentFolderId = ""
        root.currentFolderName = ""
        root.folderHistory = []
        screen = page
    }

    /** Open rename only for one selected file, never for folders or multi-select. */
    function requestSelectedFileRename() {
        if (root.selectedObjects.length !== 1 ||
                root.selectedObjects[0].type !== "file")
            return
        root.pendingRenameFileId = root.selectedObjects[0].id
        root.pendingRenameFileName = root.selectedObjects[0].name
        root.renameFileDialogObject = PopupUtils.open(fileRenameDialogComponent)
    }

    function requestSelectedFolderRename() {
        if (root.selectedObjects.length !== 1 ||
                root.selectedObjects[0].type !== "folder")
            return
        root.pendingRenameFolderId = root.selectedObjects[0].id
        root.pendingRenameFolderName = root.selectedObjects[0].name
        root.folderRenameMessage = ""
        root.folderRenameDialogObject = PopupUtils.open(folderRenameDialogComponent)
    }

    function requestSelectedFolderColour() {
        if (root.selectedObjects.length !== 1 ||
                root.selectedObjects[0].type !== "folder")
            return
        root.pendingFolderColourId = root.selectedObjects[0].id
        root.folderColourMessage = ""
        root.folderColourDialogObject = PopupUtils.open(folderColourDialogComponent)
    }

    function requestSelectedFolderArchive() {
        if (root.selectedObjects.length !== 1 ||
                root.selectedObjects[0].type !== "folder")
            return
        root.pendingArchiveFolderId = root.selectedObjects[0].id
        root.pendingArchiveFolderName = root.selectedObjects[0].name
        root.folderArchiveDialogObject = PopupUtils.open(folderArchiveDialogComponent)
    }

    function downloadSelectedFolderArchive(format) {
        var prepared = VaultManager.prepareFolderArchiveForContentHub(
                    root.pendingArchiveFolderId, format)
        if (!prepared || prepared.length !== 1) {
            root.showImportMessage(VaultManager.lastError)
            return
        }
        root.pendingExportItems = prepared
        root.folderArchiveImport = false
        root.importFolderId = ""
        PopupUtils.close(root.folderArchiveDialogObject)
        root.folderArchiveDialogObject = null
        root.pendingArchiveFolderId = ""
        root.pendingArchiveFolderName = ""
        root.openContentPicker(ContentType.All, true)
        root.clearSelection()
    }

    function requestSelectedObjectsMove() {
        root.importMessage = ""
        root.pendingMoveObjects = root.selectedObjects.slice(0)
        if (root.pendingMoveObjects.length > 0)
            root.moveDialogObject = PopupUtils.open(fileMoveDialogComponent)
    }

    // Export selected files as ordinary decrypted copies. Folders are not
    // downloadable objects; keep the action hidden unless every selection
    // is a file so the result is predictable.
    /** Prepare selected files privately, then let Content Hub choose the destination. */
    function downloadSelectedFiles() {
        var fileIds = []
        for (var i = 0; i < root.selectedObjects.length; ++i) {
            var item = root.selectedObjects[i]
            if (item.type === "file")
                fileIds.push(item.id)
        }
        if (fileIds.length === 0)
            return

        var prepared = VaultManager.prepareFilesForContentHub(fileIds)
        if (!prepared || prepared.length !== fileIds.length) {
            root.showImportMessage(VaultManager.lastError)
            return
        }

        pendingExportItems = prepared
        folderArchiveImport = false
        importFolderId = ""
        // ContentType.All allows File Manager to accept arbitrary file formats.
        openContentPicker(ContentType.All, true)
        root.clearSelection()
    }

    function selectionContainsOnlyFiles() {
        if (root.selectedObjects.length === 0)
            return false
        for (var i = 0; i < root.selectedObjects.length; ++i) {
            if (root.selectedObjects[i].type !== "file")
                return false
        }
        return true
    }

    function isFolderWithin(folderId, ancestorId) {
        var currentId = folderId
        var allFolders = VaultManager.folders
        while (currentId.length > 0) {
            if (currentId === ancestorId)
                return true
            var parentId = ""
            for (var i = 0; i < allFolders.length; ++i) {
                if (allFolders[i].id === currentId) {
                    parentId = allFolders[i].parentId
                    break
                }
            }
            if (parentId === currentId)
                break
            currentId = parentId
        }
        return false
    }

    function categoryForObject(item) {
        if (item.type === "folder") {
            var folders = VaultManager.folders
            for (var i = 0; i < folders.length; ++i) {
                if (folders[i].id === item.id)
                    return folders[i].category
            }
        } else {
            var files = VaultManager.files
            for (var j = 0; j < files.length; ++j) {
                if (files[j].id === item.id)
                    return files[j].category
            }
        }
        return ""
    }

    function destinationIsAllowed(folderId) {
        var destinationCategory = ""
        if (folderId.length > 0) {
            var folders = VaultManager.folders
            for (var d = 0; d < folders.length; ++d) {
                if (folders[d].id === folderId) {
                    destinationCategory = folders[d].category
                    break
                }
            }
        }
        for (var i = 0; i < root.pendingMoveObjects.length; ++i) {
            var item = root.pendingMoveObjects[i]
            if (item.type === "folder" && folderId.length > 0 &&
                    root.isFolderWithin(folderId, item.id))
                return false
            var itemCategory = root.categoryForObject(item)
            if (folderId.length > 0 && destinationCategory !== "All") {
                // The storage layer checks every descendant before allowing
                // an All folder to adopt the destination category. Files and
                // already category-specific folders remain category-bound.
                if (item.type !== "folder" && itemCategory !== destinationCategory)
                    return false
                if (item.type === "folder" &&
                        itemCategory !== "All" &&
                        itemCategory !== destinationCategory)
                    return false
            }
        }
        return true
    }

    function moveSelectedObjects(destinationId) {
        if (!root.destinationIsAllowed(destinationId)) {
            root.showImportMessage(i18n.tr("The selected items cannot be moved to that destination. Check the folder hierarchy and category compatibility."))
            return false
        }
        var movedCount = 0
        for (var i = 0; i < root.pendingMoveObjects.length; ++i) {
            var item = root.pendingMoveObjects[i]
            var moved = item.type === "folder"
                    ? VaultManager.moveFolderToFolder(item.id, destinationId)
                    : VaultManager.moveFileToFolder(item.id, destinationId)
            if (!moved) {
                root.showImportMessage(movedCount > 0
                        ? i18n.tr("Some items were moved, but the remaining items could not be moved: ") + VaultManager.lastError
                        : VaultManager.lastError)
                return false
            }
            ++movedCount
        }
        root.showImportMessage(i18n.tr("%1 items moved.").arg(movedCount))
        root.clearSelection()
        return true
    }

    function requestFileDeletion(fileId, fileName) {
        root.pendingDeleteFileId = fileId
        root.pendingDeleteFileName = fileName
        root.fileDeletionDialogObject = PopupUtils.open(fileDeletionDialogComponent)
    }

    function isObjectSelected(objectType, objectId) {
        for (var i = 0; i < root.selectedObjects.length; ++i) {
            if (root.selectedObjects[i].type === objectType &&
                    root.selectedObjects[i].id === objectId)
                return true
        }
        return false
    }

    function selectObject(objectType, objectId, objectName) {
        if (objectType.length === 0) {
            root.clearSelection()
            return
        }
        var next = root.selectedObjects.slice(0)
        var found = -1
        for (var i = 0; i < next.length; ++i) {
            if (next[i].type === objectType && next[i].id === objectId) {
                found = i
                break
            }
        }
        if (found >= 0)
            next.splice(found, 1)
        else
            next.push({ type: objectType, id: objectId, name: objectName })
        root.selectedObjects = next
        root.selectedObjectType = next.length > 0 ? next[0].type : ""
        root.selectedObjectId = next.length > 0 ? next[0].id : ""
        root.selectedObjectName = next.length > 0 ? next[0].name : ""
    }

    function clearSelection() {
        root.selectedObjects = []
        root.selectedObjectType = ""
        root.selectedObjectId = ""
        root.selectedObjectName = ""
    }

    function folderDepth(folderId) {
        var depth = 0
        var currentId = folderId
        var allFolders = VaultManager.folders
        while (currentId.length > 0) {
            var parentId = ""
            for (var i = 0; i < allFolders.length; ++i) {
                if (allFolders[i].id === currentId) {
                    parentId = allFolders[i].parentId
                    break
                }
            }
            if (parentId.length === 0)
                break
            ++depth
            currentId = parentId
        }
        return depth
    }

    function deleteSelectedObjects() {
        var filesToDelete = []
        var foldersToDelete = []
        for (var i = 0; i < root.pendingDeleteObjects.length; ++i) {
            var item = root.pendingDeleteObjects[i]
            if (item.type === "file")
                filesToDelete.push(item.id)
            else if (item.type === "folder")
                foldersToDelete.push(item.id)
        }

        // A selected folder is deletable only when all descendants are selected.
        for (var f = 0; f < foldersToDelete.length; ++f) {
            var folderId = foldersToDelete[f]
            for (var j = 0; j < VaultManager.files.length; ++j) {
                var file = VaultManager.files[j]
                if (root.isFolderWithin(file.folderId, folderId) &&
                        filesToDelete.indexOf(file.id) < 0) {
                    root.showImportMessage(i18n.tr("Select every file inside a folder before deleting that folder."))
                    return false
                }
            }
            for (var k = 0; k < VaultManager.folders.length; ++k) {
                var child = VaultManager.folders[k]
                if (root.isFolderWithin(child.id, folderId) &&
                        foldersToDelete.indexOf(child.id) < 0) {
                    root.showImportMessage(i18n.tr("Select every nested folder before deleting its parent."))
                    return false
                }
            }
        }

        for (var d = 0; d < filesToDelete.length; ++d) {
            if (!VaultManager.removeImportedFile(filesToDelete[d])) {
                root.showImportMessage(d > 0
                        ? i18n.tr("Some items were deleted, but the remaining items could not be deleted: ") + VaultManager.lastError
                        : VaultManager.lastError)
                return false
            }
        }
        foldersToDelete.sort(function(a, b) {
            return root.folderDepth(b) - root.folderDepth(a)
        })
        for (var g = 0; g < foldersToDelete.length; ++g) {
            if (!VaultManager.removeFolder(foldersToDelete[g])) {
                root.showImportMessage(i18n.tr("Some items were deleted, but the remaining items could not be deleted: ") + VaultManager.lastError)
                return false
            }
        }
        root.showImportMessage(i18n.tr("%1 items deleted from this vault.").arg(root.pendingDeleteObjects.length))
        root.clearSelection()
        return true
    }

    function deleteSelectedObject() {
        root.importMessage = ""
        root.pendingDeleteObjects = root.selectedObjects.slice(0)
        if (root.pendingDeleteObjects.length > 0)
            root.fileDeletionDialogObject = PopupUtils.open(selectionDeletionDialogComponent)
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
            // Restart the accent from the vault's original colour each time it opens.
            vaultHeaderFadeAnimation.stop()
            vaultHeaderAccentColor = root.activeVaultHeaderColor()
            vaultHeaderFadeAnimation.from = root.activeVaultHeaderColor()
            vaultHeaderFadeAnimation.to = Qt.darker(root.activeVaultHeaderColor(), 3.2)
            vaultHeaderFadeAnimation.start()
            // Open the combined library by default after either unlock method.
            screen = "all"
        }
    }

    // Keep the vault interface alive so its navigation and scroll position are
    // restored instantly, but remove its entire scene-graph subtree during
    // playback. The dedicated VideoViewer then becomes the only visible page,
    // reducing background composition and input work on the phone GPU.
    Page {
        id: libraryPage
        anchors.fill: parent
        visible: !videoViewer.opened
        enabled: visible

        header: PageHeader {
            id: pageHeader
            // Keep the content header neutral; the vault colour is a
            // restrained identity accent rather than a full header backdrop.
            StyleHints {
                backgroundColor: theme.palette.normal.background
                foregroundColor: theme.palette.normal.baseText
                dividerColor: theme.palette.normal.background
            }

            // A slim strip identifies the active vault without overwhelming
            // the shared Stronghold header styling.
            Rectangle {
                anchors.top: parent.top
                anchors.left: parent.left
                anchors.right: parent.right
                height: root.isVaultContentScreen() ? units.gu(0.45) : 0
                // Keep the final dark tint visible after the minute-long fade.
                color: root.vaultHeaderAccentColor
                opacity: 0.85
                z: 10
            }
            title: {
                if (root.screen === "create") return i18n.tr("Create vault")
                if (root.screen === "recovery") return i18n.tr("Save recovery key")
                if (root.screen === "unlock") return i18n.tr("Unlock vault")
                if (root.screen === "all") return i18n.tr("All") + (root.currentFolderName.length ? " / " + root.currentFolderName : "")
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
                             ((root.screen === "all" || root.screen === "photos" || root.screen === "videos" || root.screen === "files") && root.currentFolderId.length > 0)
                    onTriggered: {
                        if (root.currentFolderId.length > 0 &&
                            (root.screen === "all" || root.screen === "photos" || root.screen === "videos" || root.screen === "files"))
                            root.goUpFolder()
                        else
                            root.showVaults()
                    }
                }
            ]
            // Keep the original compact header action layout. The larger,
            // adaptive touch targets belong to the object selection menu below.
            trailingActionBar.numberOfSlots: 2
            trailingActionBar.actions: [
                Action {
                    iconName: "search"
                    text: i18n.tr("Search vault contents")
                    visible: root.screen === "all" || root.screen === "photos" ||
                             root.screen === "videos" || root.screen === "files"
                    onTriggered: {
                        root.librarySearchVisible = !root.librarySearchVisible
                        root.librarySearchRecursive = false
                        if (!root.librarySearchVisible) {
                            root.librarySearchText = ""
                        } else {
                            Qt.callLater(function() { librarySearchField.forceActiveFocus() })
                        }
                    }
                },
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
                    // Use a bundled monochrome icon because some device icon
                    // themes do not provide folder-new consistently.
                    iconSource: "qrc:/assets/folder-plus.svg"
                    text: i18n.tr("Create folder")
                    visible: root.screen === "all" || root.screen === "photos" || root.screen === "videos" || root.screen === "files"
                    onTriggered: root.requestFolderCreation()
                },
                Action {
                    iconName: "lock"
                    text: i18n.tr("Lock")
                    visible: root.screen === "all" || root.screen === "photos" || root.screen === "videos" || root.screen === "files"
                    onTriggered: {
                        VaultManager.lockVault()
                        root.showVaults()
                    }
                },
                Action {
                    iconName: "settings"
                    text: i18n.tr("Settings")
                    visible: root.screen === "vaults"
                    onTriggered: PopupUtils.open(settingsDialogComponent)
                },
                Action {
                    iconName: "info"
                    text: i18n.tr("About Stronghold")
                    visible: root.screen === "vaults"
                    onTriggered: PopupUtils.open(aboutDialogComponent)
                }
            ]
        }

        Rectangle {
            id: librarySearchBar
            anchors {
                top: pageHeader.bottom
                left: parent.left
                right: parent.right
            }
            height: root.librarySearchVisible &&
                    (root.screen === "all" || root.screen === "photos" ||
                     root.screen === "videos" || root.screen === "files")
                    ? units.gu(11) : 0
            visible: height > 0
            clip: true
            color: theme.palette.normal.background

            ColumnLayout {
                anchors.fill: parent
                anchors.leftMargin: units.gu(2)
                anchors.rightMargin: units.gu(2)
                anchors.topMargin: units.gu(0.5)
                anchors.bottomMargin: units.gu(0.5)
                spacing: units.gu(0.5)

                RowLayout {
                    Layout.fillWidth: true
                    spacing: units.gu(1)

                    TextField {
                        id: librarySearchField
                        Layout.fillWidth: true
                        placeholderText: i18n.tr("Search files and folders")
                        text: root.librarySearchText
                        onTextChanged: root.librarySearchText = text
                        inputMethodHints: Qt.ImhNoPredictiveText
                    }
                    Button {
                        text: i18n.tr("Clear")
                        visible: root.librarySearchText.length > 0
                        onClicked: {
                            root.librarySearchText = ""
                            librarySearchField.forceActiveFocus()
                        }
                    }
                }

                Button {
                    Layout.alignment: Qt.AlignLeft
                    text: root.librarySearchRecursive
                            ? i18n.tr("Search subfolders: On")
                            : i18n.tr("Search subfolders: Off")
                    onClicked: root.librarySearchRecursive =
                            !root.librarySearchRecursive
                }
            }
        }

        Rectangle {
            id: selectionBar
            anchors {
                top: librarySearchBar.bottom
                left: parent.left
                right: parent.right
            }
            // Keep the bar in the layout while on a library page so its
            // height and the content below can animate together.
            property bool selectionActive: root.selectedObjects.length > 0
                    && (root.screen === "all" || root.screen === "photos" || root.screen === "videos"
                        || root.screen === "files")
            visible: root.screen === "all" || root.screen === "photos" || root.screen === "videos"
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
                anchors.leftMargin: units.gu(0.5)
                anchors.rightMargin: units.gu(0.5)
                spacing: units.gu(0.5)

                Label {
                    Layout.fillWidth: true
                    text: i18n.tr("%1 selected").arg(root.selectedObjects.length)
                    elide: Text.ElideMiddle
                    font.bold: true
                }
                // Compact icon actions keep the selection bar usable on
                // narrow phone screens. Accessible names retain clear labels.
                Button {
                    // Adapt to available width, preferring extra padding
                    // and limiting growth to twice the original button size.
                    Layout.minimumWidth: units.gu(3.5)
                    Layout.preferredWidth: units.gu(5)
                    Layout.maximumWidth: units.gu(7)
                    Layout.preferredHeight: units.gu(5)
                    Layout.maximumHeight: units.gu(7)
                    visible: root.selectedObjects.length === 1 &&
                             root.selectedObjects[0].type === "file"
                    Accessible.name: i18n.tr("Rename")
                    onClicked: root.requestSelectedFileRename()

                    Icon {
                        anchors.centerIn: parent
                        width: units.gu(2)
                        height: units.gu(2)
                        name: "edit"
                        color: theme.palette.normal.baseText
                    }
                }
                Button {
                    Layout.minimumWidth: units.gu(3.5)
                    Layout.preferredWidth: units.gu(5)
                    Layout.maximumWidth: units.gu(7)
                    Layout.preferredHeight: units.gu(5)
                    Layout.maximumHeight: units.gu(7)
                    visible: root.selectedObjects.length === 1 &&
                             root.selectedObjects[0].type === "folder"
                    Accessible.name: i18n.tr("Rename folder")
                    onClicked: root.requestSelectedFolderRename()
                    Icon {
                        anchors.centerIn: parent
                        width: units.gu(2)
                        height: units.gu(2)
                        name: "edit"
                        color: theme.palette.normal.baseText
                    }
                }
                Button {
                    Layout.minimumWidth: units.gu(3.5)
                    Layout.preferredWidth: units.gu(5)
                    Layout.maximumWidth: units.gu(7)
                    Layout.preferredHeight: units.gu(5)
                    Layout.maximumHeight: units.gu(7)
                    visible: root.selectedObjects.length === 1 &&
                             root.selectedObjects[0].type === "folder"
                    Accessible.name: i18n.tr("Folder colour")
                    onClicked: root.requestSelectedFolderColour()
                    Rectangle {
                        anchors.centerIn: parent
                        width: units.gu(2.2)
                        height: units.gu(2.2)
                        radius: width / 2
                        color: {
                            var selectedId = root.selectedObjects.length === 1
                                    ? root.selectedObjects[0].id : ""
                            var selectedColor = ""
                            var folders = VaultManager.folders
                            for (var i = 0; i < folders.length; ++i) {
                                if (folders[i].id === selectedId) {
                                    selectedColor = folders[i].color || ""
                                    break
                                }
                            }
                            return selectedColor.length > 0
                                    ? selectedColor : theme.palette.normal.baseText
                        }

                    }
                }
                Button {
                    // Adapt to available width, preferring extra padding
                    // and limiting growth to twice the original button size.
                    Layout.minimumWidth: units.gu(3.5)
                    Layout.preferredWidth: units.gu(5)
                    Layout.maximumWidth: units.gu(7)
                    Layout.preferredHeight: units.gu(5)
                    Layout.maximumHeight: units.gu(7)
                    Accessible.name: i18n.tr("Move")
                    onClicked: root.requestSelectedObjectsMove()

                    // Centre the folder in the button, then overlay the
                    // move chevron in the middle of the folder glyph.
                    Item {
                        anchors.centerIn: parent
                        width: units.gu(2.5)
                        height: units.gu(2.5)
                        Icon {
                            anchors.centerIn: parent
                            width: units.gu(2)
                            height: units.gu(2)
                            name: "folder"
                            color: theme.palette.normal.baseText
                        }
                        Icon {
                            anchors.centerIn: parent
                            width: units.gu(1.2)
                            height: units.gu(1.2)
                            name: "go-next"
                            color: theme.palette.normal.background
                            z: 1
                        }
                    }
                }
                Button {
                    Layout.minimumWidth: units.gu(3.5)
                    Layout.preferredWidth: units.gu(5)
                    Layout.maximumWidth: units.gu(7)
                    Layout.preferredHeight: units.gu(5)
                    Layout.maximumHeight: units.gu(7)
                    visible: root.selectedObjects.length === 1 &&
                             root.selectedObjects[0].type === "folder"
                    Accessible.name: i18n.tr("Download folder as ZIP or TAR")
                    onClicked: root.requestSelectedFolderArchive()
                    Icon {
                        anchors.centerIn: parent
                        width: units.gu(2)
                        height: units.gu(2)
                        name: "save"
                        color: theme.palette.normal.baseText
                    }
                }
                Button {
                    // Adapt to available width, preferring extra padding
                    // and limiting growth to twice the original button size.
                    Layout.minimumWidth: units.gu(3.5)
                    Layout.preferredWidth: units.gu(5)
                    Layout.maximumWidth: units.gu(7)
                    Layout.preferredHeight: units.gu(5)
                    Layout.maximumHeight: units.gu(7)
                    visible: root.selectionContainsOnlyFiles()
                    Accessible.name: i18n.tr("Download decrypted copy")
                    onClicked: root.downloadSelectedFiles()

                    Icon {
                        anchors.centerIn: parent
                        width: units.gu(2)
                        height: units.gu(2)
                        name: "save"
                        color: theme.palette.normal.baseText
                    }
                }
                Button {
                    // Adapt to available width, preferring extra padding
                    // and limiting growth to twice the original button size.
                    Layout.minimumWidth: units.gu(3.5)
                    Layout.preferredWidth: units.gu(5)
                    Layout.maximumWidth: units.gu(7)
                    Layout.preferredHeight: units.gu(5)
                    Layout.maximumHeight: units.gu(7)
                    color: theme.palette.normal.negative
                    Accessible.name: i18n.tr("Delete")
                    onClicked: root.deleteSelectedObject()

                    Icon {
                        anchors.centerIn: parent
                        width: units.gu(2)
                        height: units.gu(2)
                        name: "delete"
                        color: "#ffffff"
                    }
                }
                Button {
                    // Adapt to available width, preferring extra padding
                    // and limiting growth to twice the original button size.
                    Layout.minimumWidth: units.gu(3.5)
                    Layout.preferredWidth: units.gu(5)
                    Layout.maximumWidth: units.gu(7)
                    Layout.preferredHeight: units.gu(5)
                    Layout.maximumHeight: units.gu(7)
                    Accessible.name: i18n.tr("Cancel")
                    onClicked: root.clearSelection()

                    Icon {
                        anchors.centerIn: parent
                        width: units.gu(2)
                        height: units.gu(2)
                        name: "close"
                        color: theme.palette.normal.baseText
                    }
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
                height: libraryFlickable.height
                onClicked: {
                    root.minimizeLibrarySearch()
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

                    // Long-press a vault to reveal its contextual actions.
                    // Keep this header directly below the page header and above
                    // the vault-list title, matching the unlocked selection bar.
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: root.selectedVaultId === "" ? 0 : units.gu(6)
                        visible: root.selectedVaultId !== ""
                        opacity: root.selectedVaultId !== "" ? 1 : 0
                        clip: true
                        color: theme.palette.normal.background
                        border.width: root.selectedVaultId !== "" ? 1 : 0
                        border.color: "#1687ff"

                        Behavior on Layout.preferredHeight {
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
                                text: {
                                    var selectedIndex = VaultManager.availableVaultIds.indexOf(root.selectedVaultId)
                                    return selectedIndex >= 0 &&
                                           selectedIndex < VaultManager.availableVaultNames.length
                                            ? VaultManager.availableVaultNames[selectedIndex]
                                            : i18n.tr("Vault selected")
                                }
                                font.bold: true
                                elide: Text.ElideRight
                            }
                            Button {
                                text: i18n.tr("Rename")
                                onClicked: root.requestVaultRename()
                            }
                            Button {
                                text: i18n.tr("Colour")
                                onClicked: root.requestVaultColourChange()
                            }
                            Button {
                                text: "×"
                                Layout.preferredWidth: units.gu(4)
                                onClicked: root.selectedVaultId = ""
                            }
                        }
                    }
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
                    // Show why an external vault may have been locked or
                    // disappeared from the list after its card was removed.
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
                                border.width: root.selectedVaultId === modelData ? 3 : 1
                                border.color: root.selectedVaultId === modelData
                                              ? theme.palette.normal.focus
                                              : theme.palette.normal.baseText
                                opacity: 0.96

                                // Name banner across the top of the card.
                                Rectangle {
                                    id: nameBanner
                                    anchors.top: parent.top
                                    anchors.left: parent.left
                                    anchors.right: parent.right
                                    height: units.gu(5)
                                    radius: units.gu(2)
                                    color: index < VaultManager.availableVaultColors.length
                                           ? VaultManager.availableVaultColors[index] : "#00BCD4"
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
                                    // A normal tap opens the vault immediately.
                                    // A long press instead selects it and reveals
                                    // the contextual Rename/Clear header above.
                                    property bool longPressHandled: false
                                    onPressed: longPressHandled = false
                                    onPressAndHold: {
                                        longPressHandled = true
                                        root.selectedVaultId = modelData
                                    }
                                    onClicked: {
                                        if (!longPressHandled) {
                                            root.selectedVaultId = modelData
                                            root.showVaultUnlockScreen()
                                        }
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
                        text: i18n.tr("Choose a name and a password of at least 6 characters. Longer, unique passwords are safer. Stronghold cannot recover a forgotten password.")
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

                    // Vault creation can fail validation or storage checks.
                    // Keep the backend error directly beside the form so a
                    // rejected creation never appears to do nothing.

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

                    // Unlock failures are reported by VaultManager directly.
                    // Keep this label on the unlock page so a rejected password
                    // is visible without relying on the library-page status banner.

                    Button {
                        Layout.fillWidth: true
                        text: i18n.tr("Unlock")
                        color: root.vaultHeaderColor(root.selectedVaultId)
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

                Pages.Files {
                    Layout.fillWidth: true
                    previewSuspended: videoViewer.opened
                    viewportTop: libraryFlickable.contentY
                    viewportHeight: libraryFlickable.height
                    viewportOffset: mapToItem(libraryFlickable.contentItem, 0, 0).y
                    title: i18n.tr("All vault contents")
                    mediaType: "all"
                    emptyText: i18n.tr("This vault is empty. Import items from a category to get started.")
                    selectedObjectId: root.selectedObjectId
                    selectedObjectType: root.selectedObjectType
                    selectedObjects: root.selectedObjects
                    onObjectSelected: root.selectObject(objectType, objectId, objectName)
                    onFileActivated: {
                        if ((mimeType && mimeType.toLowerCase() === "application/pdf") ||
                                fileName.toLowerCase().slice(-4) === ".pdf")
                            root.openPdf(fileId, fileName)
                        else if (root.isTextDocument(fileName, mimeType))
                            root.openTextFile(fileId, fileName)
                        else if (root.isVideoFile(fileId, mimeType))
                            root.openVideo(fileId, fileName)
                        else
                            root.openImage(fileId, fileName, mimeType)
                    }
                    visible: root.screen === "all"
                    folders: root.foldersForCurrentLocation()
                    allFolders: VaultManager.folders
                    currentFolderId: root.currentFolderId
                    currentFolderName: root.currentFolderName
                    onFolderOpened: root.openFolder(folderId, folderName)
                    onCreateFolderRequested: root.createFolder(folderName, parentFolderId)
                    onDeleteFolderRequested: root.requestFolderDeletion(folderId, folderName)
                    onMoveRequested: root.requestFileMove(fileId)
                    files: root.filesForPage("all")
                    importMessage: root.importMessage
                    onDeleteRequested: root.requestFileDeletion(fileId, fileName)
                }
                Pages.Photos {
                    Layout.fillWidth: true
                    previewSuspended: videoViewer.opened
                    viewportTop: libraryFlickable.contentY
                    viewportHeight: libraryFlickable.height
                    viewportOffset: mapToItem(libraryFlickable.contentItem, 0, 0).y
                    selectedObjectId: root.selectedObjectId
                    selectedObjectType: root.selectedObjectType
                    selectedObjects: root.selectedObjects
                    onObjectSelected: root.selectObject(objectType, objectId, objectName)
                    onFileActivated: {
                        if ((mimeType && mimeType.toLowerCase() === "application/pdf") ||
                                fileName.toLowerCase().slice(-4) === ".pdf")
                            root.openPdf(fileId, fileName)
                        else if (root.isTextDocument(fileName, mimeType))
                            root.openTextFile(fileId, fileName)
                        else if (root.isVideoFile(fileId, mimeType))
                            root.openVideo(fileId, fileName)
                        else
                            root.openImage(fileId, fileName, mimeType)
                    }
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
                    previewSuspended: videoViewer.opened
                    viewportTop: libraryFlickable.contentY
                    viewportHeight: libraryFlickable.height
                    viewportOffset: mapToItem(libraryFlickable.contentItem, 0, 0).y
                    selectedObjectId: root.selectedObjectId
                    selectedObjectType: root.selectedObjectType
                    selectedObjects: root.selectedObjects
                    onObjectSelected: root.selectObject(objectType, objectId, objectName)
                    onFileActivated: {
                        if ((mimeType && mimeType.toLowerCase() === "application/pdf") ||
                                fileName.toLowerCase().slice(-4) === ".pdf")
                            root.openPdf(fileId, fileName)
                        else if (root.isTextDocument(fileName, mimeType))
                            root.openTextFile(fileId, fileName)
                        else if (root.isVideoFile(fileId, mimeType))
                            root.openVideo(fileId, fileName)
                        else
                            root.openImage(fileId, fileName, mimeType)
                    }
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
                    previewSuspended: videoViewer.opened
                    selectedObjectId: root.selectedObjectId
                    selectedObjectType: root.selectedObjectType
                    selectedObjects: root.selectedObjects
                    onObjectSelected: root.selectObject(objectType, objectId, objectName)
                    onFileActivated: {
                        if ((mimeType && mimeType.toLowerCase() === "application/pdf") ||
                                fileName.toLowerCase().slice(-4) === ".pdf")
                            root.openPdf(fileId, fileName)
                        else if (root.isTextDocument(fileName, mimeType))
                            root.openTextFile(fileId, fileName)
                        else if (root.isVideoFile(fileId, mimeType))
                            root.openVideo(fileId, fileName)
                        else
                            root.openImage(fileId, fileName, mimeType)
                    }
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
            visible: root.screen === "all" || root.screen === "photos" || root.screen === "videos" ||
                     root.screen === "files"
            color: theme.palette.normal.background
            border.width: 1
            border.color: theme.palette.normal.baseText

            Row {
                anchors.fill: parent
                spacing: 0

                Repeater {
                    model: [
                        { page: "all", label: i18n.tr("All"), symbol: "▦" },
                        { page: "photos", label: i18n.tr("Photos"), symbol: "📷︎" },
                        { page: "videos", label: i18n.tr("Videos"), symbol: "📽️" },
                        { page: "files", label: i18n.tr("Files"), symbol: "🗃️" }
                    ]
                    delegate: AbstractButton {
                        width: parent.width / 4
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


    // Keep import progress visible without covering the library or blocking
    // navigation. Background verification can take time on large vaults, so
    // users must still be able to browse their existing encrypted files.
    Rectangle {
        width: parent.width * 0.90
        height: importProgressColumn.implicitHeight + units.gu(3)
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.bottom
        anchors.bottomMargin: units.gu(7)
        z: 998
        visible: VaultManager.importInProgress
        radius: units.gu(1)
        color: "#dd20242b"

        Column {
            id: importProgressColumn
            anchors.centerIn: parent
            width: parent.width - units.gu(3)
            spacing: units.gu(1)
            Label {
                width: parent.width
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.WordWrap
                color: "white"
                text: VaultManager.importStatus
            }
            ProgressBar {
                width: parent.width
                minimumValue: 0
                maximumValue: 100
                value: Math.max(0, VaultManager.importProgress)
                indeterminate: VaultManager.importProgress < 0
            }
            Label {
                width: parent.width
                horizontalAlignment: Text.AlignHCenter
                color: "white"
                text: VaultManager.importProgress < 0
                      ? i18n.tr("Please wait…")
                      : VaultManager.importProgress + "%"
            }
        }
    }

    // Preserve the original Content Hub source peers for ordinary '+' imports.
    // The provider chooser remains dedicated to ZIP folder imports.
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

    // Full-screen image viewer adapted from Astro's gesture-based viewer.
    // Its source is a transient in-memory data URL, never a plaintext disk path.
    // The provider chooser is distinct from ContentPeer.request(), which
    // only contacts the default provider and does not display this screen.
    ContentPeerPicker {
        id: contentPeerPicker
        anchors.fill: parent
        z: 999
        visible: root.contentPickerVisible
        showTitle: false
        contentType: root.requestedContentType
        handler: root.contentPickerIsExport
                 ? ContentHandler.Destination : ContentHandler.Source

        // Use the ContentPeer supplied by the selection signal, matching
        // Astro's working Content Hub hand-off. Do not re-read a picker
        // property after the chooser has started dismissing itself.
        onPeerSelected: root.startContentTransfer(peer)
        onCancelPressed: root.cancelContentPicker()
    }

    // Content Hub expects ContentItem objects containing local file URLs.
    Component {
        id: exportContentItemComponent
        ContentItem {}
    }

    ContentTransferHint {
        anchors.fill: parent
        z: 1000
        activeTransfer: root.activeTransfer
    }

    Components.ImageViewer {
        id: imageViewer
        anchors.fill: parent
        z: 1000
        onCloseRequested: root.closeImageViewer()
    }

    Components.VideoViewer {
        id: videoViewer
        anchors.fill: parent
        z: 1001
        onCloseRequested: root.closeVideoViewer()
        onPlaybackSurfaceVisible: {
            var fileId = root.pendingVideoStartFileId
            if (fileId.length === 0 || !videoViewer.opened)
                return
            root.pendingVideoStartFileId = ""
            VaultManager.startVideoPlaybackWhenSurfaceReady(fileId)
        }
    }

    Connections {
        target: VaultManager
        onVideoPlaybackStartFailed: {
            if (fileId !== root.activeVideoFileId)
                return
            videoViewer.opened = false
            videoViewer.fileName = ""
            root.activeVideoFileId = ""
            root.pendingVideoStartFileId = ""
            root.showImportMessage(message.length > 0
                    ? message : i18n.tr("Could not play this video."))
        }
    }

    // Keep the preview player's VideoOutput attached to a real, on-window
    // surface. MediaHub can report PlayingState and 100% buffering while
    // silently withholding decoded frames if this surface is tiny or hidden
    // behind the MainView background. Keep it in the normal scene-graph layer
    // (not negative z); its near-transparent output stays visually unobtrusive.
    VideoOutput {
        id: previewVideoOutput
        anchors.fill: parent
        z: 0
        opacity: 0.01
        visible: !videoViewer.opened
        source: VaultManager.previewVideoSource
        fillMode: VideoOutput.PreserveAspectFit
        Component.onCompleted: console.log(
            "Stronghold preview UI: VideoOutput created; source =", source,
            "visible =", visible, "size =", width, "x", height)
        onVisibleChanged: {
            VaultManager.recordVideoSurfaceEvent("preview", "visible",
                                                  visible, width, height,
                                                  window !== null)
            console.log("Stronghold preview UI: VideoOutput visible =", visible,
                        "size =", width, "x", height)
        }
        onSourceChanged: VaultManager.recordVideoSurfaceEvent(
            "preview", "source", visible, width, height, window !== null)
        onWidthChanged: VaultManager.recordVideoSurfaceEvent(
            "preview", "width", visible, width, height, window !== null)
        onHeightChanged: VaultManager.recordVideoSurfaceEvent(
            "preview", "height", visible, width, height, window !== null)
    }

    Components.PdfViewer {
        id: pdfViewer
        anchors.fill: parent
        z: 1002
        onCloseRequested: root.closePdfViewer()
        onPreviousRequested: root.showPdfPage(currentPage - 1)
        onNextRequested: root.showPdfPage(currentPage + 1)
        // Re-render the current page at a higher DPI after zooming. Replacing
        // the image does not reset the current zoom or pan position.
        onRenderRequested: {
            var rendered = VaultManager.renderPdfPage(pageNumber, scaleFactor)
            if (rendered.length === 0) {
                root.showImportMessage(VaultManager.lastError.length > 0
                        ? VaultManager.lastError : i18n.tr("Could not render this PDF page."))
                return
            }
            pdfViewer.pageImageUrl = rendered
            pdfViewer.renderedScale = scaleFactor
        }
    }

    Components.TextViewer {
        id: textViewer
        anchors.fill: parent
        z: 1003
        onCloseRequested: root.closeTextFile()
        onPreviousRequested: root.showTextPage(currentPage - 1)
        onNextRequested: root.showTextPage(currentPage + 1)
    }

    // C++ locks the vault as soon as the application becomes inactive.
    // Reflect that state immediately in the UI and discard transient inputs.
    Connections {
        target: VaultManager
        onUnlockedChanged: {
            if (!VaultManager.unlocked) {
                root.closeImageViewer()
                root.closeVideoViewer()
                root.closePdfViewer()
                root.closeTextFile()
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

    // Content Hub is the supported way to exchange files with other
    // confined Ubuntu Touch applications. Imports preserve their source;
    // exports provide short-lived decrypted copies from private cache storage.
    Connections {
        target: root.activeTransfer
        onStateChanged: root.handleContentTransferState(root.activeTransfer, true)
    }

    // A destination can report Collected while Stronghold is backgrounded,
    // before its save UI has finished. Complete cleanup only after the user
    // returns to Stronghold, so the provider can still read the staged file.
    // Require a stable foreground return before releasing the transfer lock
    // exemption. Ubuntu Touch may briefly report Active during app hand-offs.
    Timer {
        id: contentExportReturnTimer
        interval: 2000
        repeat: false
        onTriggered: {
            if (Qt.application.state === Qt.ApplicationActive &&
                    root.exportCollectedWaitingForReturn &&
                    root.activeTransfer) {
                root.finishContentTransfer(root.activeTransfer)
            }
        }
    }

    Connections {
        target: Qt.application
        onStateChanged: {
            if (Qt.application.state === Qt.ApplicationActive &&
                    root.exportCollectedWaitingForReturn &&
                    root.activeTransfer) {
                contentExportReturnTimer.restart()
            } else {
                contentExportReturnTimer.stop()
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
                text: i18n.tr("Import folder (.zip)")
                onClicked: {
                    folderNameField.text = ""
                    root.folderCreationDialogObject = null
                    PopupUtils.close(folderCreationDialog)

                    // Wait until the Lomiri popup exit animation has completed.
                    // A next-event-loop callback can still run while the popup
                    // is visible, causing Content Hub to ignore the request.
                    folderImportLaunchTimer.start()
                }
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

    Component {
        id: folderArchiveDialogComponent

        Dialog {
            id: folderArchiveDialog
            title: i18n.tr("Download folder")
            text: i18n.tr("Choose an archive format for %1 and all its contents.")
                    .arg(root.pendingArchiveFolderName)

            Button {
                width: parent.width
                text: i18n.tr("Download as ZIP")
                onClicked: root.downloadSelectedFolderArchive("zip")
            }
            Button {
                width: parent.width
                text: i18n.tr("Download as TAR")
                onClicked: root.downloadSelectedFolderArchive("tar")
            }
            Button {
                width: parent.width
                text: i18n.tr("Cancel")
                onClicked: {
                    root.pendingArchiveFolderId = ""
                    root.pendingArchiveFolderName = ""
                    root.folderArchiveDialogObject = null
                    PopupUtils.close(folderArchiveDialog)
                }
            }
            Component.onDestruction: {
                root.pendingArchiveFolderId = ""
                root.pendingArchiveFolderName = ""
                root.folderArchiveDialogObject = null
            }
        }
    }

    // Folder colours are stored inside the encrypted vault index.
    Component {
        id: folderColourDialogComponent

        Dialog {
            id: folderColourDialog
            title: i18n.tr("Choose folder colour")
            text: i18n.tr("Choose a subtle accent for this folder.")

            GridLayout {
                width: parent.width
                columns: 3
                rowSpacing: units.gu(1)
                columnSpacing: units.gu(1)
                Repeater {
                    model: root.vaultHeaderPalette
                    delegate: Rectangle {
                        Layout.preferredWidth: units.gu(8)
                        Layout.preferredHeight: units.gu(7)
                        radius: units.gu(1.5)
                        color: modelData
                        border.width: 2
                        border.color: "#ffffff"
                        MouseArea {
                            anchors.fill: parent
                            onClicked: {
                                if (VaultManager.setFolderColor(root.pendingFolderColourId, modelData)) {
                                    root.pendingFolderColourId = ""
                                    root.folderColourMessage = ""
                                    root.folderColourDialogObject = null
                                    PopupUtils.close(folderColourDialog)
                                } else {
                                    root.folderColourMessage = VaultManager.lastError
                                }
                            }
                        }
                    }
                }
            }
            Button {
                width: parent.width
                text: i18n.tr("Use default colour")
                onClicked: {
                    if (VaultManager.setFolderColor(root.pendingFolderColourId, "")) {
                        root.pendingFolderColourId = ""
                        root.folderColourMessage = ""
                        root.folderColourDialogObject = null
                        PopupUtils.close(folderColourDialog)
                    } else {
                        root.folderColourMessage = VaultManager.lastError
                    }
                }
            }
            Label {
                width: parent.width
                visible: root.folderColourMessage.length > 0
                wrapMode: Text.WordWrap
                text: root.folderColourMessage
                color: theme.palette.normal.negative
            }
            Button {
                width: parent.width
                text: i18n.tr("Cancel")
                onClicked: {
                    root.pendingFolderColourId = ""
                    root.folderColourMessage = ""
                    root.folderColourDialogObject = null
                    PopupUtils.close(folderColourDialog)
                }
            }
            Component.onDestruction: {
                root.pendingFolderColourId = ""
                root.folderColourMessage = ""
                root.folderColourDialogObject = null
            }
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
                        root.showImportMessage(i18n.tr("Folder deleted."))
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
            title: i18n.tr("Move selected items")
            text: i18n.tr("Choose a destination. Selected folders carry their nested contents with them.")

            Label {
                width: parent.width
                visible: root.importMessage.length > 0
                wrapMode: Text.WordWrap
                text: root.importMessage
                color: theme.palette.normal.negative
            }

            Button {
                width: parent.width
                text: i18n.tr("Vault root")
                onClicked: {
                    if (root.moveSelectedObjects("")) {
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
                    visible: root.destinationIsAllowed(modelData.id)
                    onClicked: {
                        if (root.moveSelectedObjects(modelData.id)) {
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
                root.pendingMoveObjects = []
                root.moveDialogObject = null
            }
        }
    }

    // Confirm a bulk delete before touching encrypted records.
    Component {
        id: selectionDeletionDialogComponent

        Dialog {
            id: selectionDeletionDialog
            title: i18n.tr("Delete selected items?")
            text: i18n.tr("Permanently delete %1 selected items from this vault? Original files outside Stronghold will remain untouched. Folders can only be deleted when all their contents are also selected.").arg(root.pendingDeleteObjects.length)

            Label {
                width: parent.width
                visible: root.importMessage.length > 0
                wrapMode: Text.WordWrap
                text: root.importMessage
                color: theme.palette.normal.negative
            }
            Button {
                width: parent.width
                text: i18n.tr("Cancel")
                onClicked: {
                    root.pendingDeleteObjects = []
                    root.fileDeletionDialogObject = null
                    PopupUtils.close(selectionDeletionDialog)
                }
            }
            Button {
                width: parent.width
                text: i18n.tr("Delete permanently")
                color: theme.palette.normal.negative
                onClicked: {
                    if (root.deleteSelectedObjects()) {
                        root.pendingDeleteObjects = []
                        root.fileDeletionDialogObject = null
                        PopupUtils.close(selectionDeletionDialog)
                    }
                }
            }
            Component.onDestruction: {
                root.pendingDeleteObjects = []
                root.fileDeletionDialogObject = null
            }
        }
    }

    // Folder names are encrypted index metadata; changing one preserves
    // its stable ID, colour, hierarchy, descendants and contained files.
    Component {
        id: folderRenameDialogComponent

        Dialog {
            id: folderRenameDialog
            title: i18n.tr("Rename folder")
            text: i18n.tr("Choose a new name for this folder.")

            TextField {
                id: renameFolderNameField
                width: parent.width
                text: root.pendingRenameFolderName
                placeholderText: i18n.tr("Folder name")
                maximumLength: 255
            }
            Label {
                width: parent.width
                visible: root.folderRenameMessage.length > 0
                wrapMode: Text.WordWrap
                text: root.folderRenameMessage
                color: theme.palette.normal.negative
            }
            Button {
                width: parent.width
                text: i18n.tr("Save")
                enabled: renameFolderNameField.text.trim().length > 0 &&
                         renameFolderNameField.text.trim() !== root.pendingRenameFolderName
                onClicked: {
                    if (VaultManager.renameFolder(root.pendingRenameFolderId,
                                                  renameFolderNameField.text.trim())) {
                        root.showImportMessage(i18n.tr("Folder renamed."))
                        root.clearSelection()
                        root.pendingRenameFolderId = ""
                        root.pendingRenameFolderName = ""
                        root.folderRenameMessage = ""
                        root.folderRenameDialogObject = null
                        PopupUtils.close(folderRenameDialog)
                    } else {
                        root.folderRenameMessage = VaultManager.lastError
                    }
                }
            }
            Button {
                width: parent.width
                text: i18n.tr("Cancel")
                onClicked: {
                    root.pendingRenameFolderId = ""
                    root.pendingRenameFolderName = ""
                    root.folderRenameMessage = ""
                    root.folderRenameDialogObject = null
                    PopupUtils.close(folderRenameDialog)
                }
            }
            Component.onDestruction: {
                root.pendingRenameFolderId = ""
                root.pendingRenameFolderName = ""
                root.folderRenameMessage = ""
                root.folderRenameDialogObject = null
            }
        }
    }

    // Rename is offered only for a single selected file. The backend
    // changes the encrypted index name; the encrypted payload is untouched.
    Component {
        id: fileRenameDialogComponent

        Dialog {
            id: fileRenameDialog
            title: i18n.tr("Rename file")
            text: i18n.tr("Choose a new name for this file.")

            TextField {
                id: renameFileNameField
                width: parent.width
                text: root.pendingRenameFileName
                placeholderText: i18n.tr("Filename")
            }
            Label {
                width: parent.width
                visible: root.importMessage.length > 0
                wrapMode: Text.WordWrap
                text: root.importMessage
                color: theme.palette.normal.negative
            }
            Button {
                width: parent.width
                text: i18n.tr("Save")
                enabled: renameFileNameField.text.trim().length > 0 &&
                         renameFileNameField.text.trim() !== root.pendingRenameFileName
                onClicked: {
                    if (VaultManager.renameFile(root.pendingRenameFileId,
                                                renameFileNameField.text.trim())) {
                        root.showImportMessage(i18n.tr("File renamed."))
                        root.clearSelection()
                        root.pendingRenameFileId = ""
                        root.pendingRenameFileName = ""
                        root.renameFileDialogObject = null
                        PopupUtils.close(fileRenameDialog)
                    } else {
                        root.showImportMessage(VaultManager.lastError)
                    }
                }
            }
            Button {
                width: parent.width
                text: i18n.tr("Cancel")
                onClicked: {
                    root.pendingRenameFileId = ""
                    root.pendingRenameFileName = ""
                    root.renameFileDialogObject = null
                    PopupUtils.close(fileRenameDialog)
                }
            }
            Component.onDestruction: {
                root.pendingRenameFileId = ""
                root.pendingRenameFileName = ""
                root.renameFileDialogObject = null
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
                        root.showImportMessage(i18n.tr("File deleted from this vault."))
                        root.clearSelection()
                        root.pendingDeleteFileId = ""
                        root.pendingDeleteFileName = ""
                        root.fileDeletionDialogObject = null
                        PopupUtils.close(fileDeletionDialog)
                    }
                }
            }
            Component.onDestruction: {
                root.pendingDeleteFileId = ""
                root.pendingDeleteFileName = ""
                root.fileDeletionDialogObject = null
            }
        }
    }

    // The display label is public metadata; renaming never unlocks the
    // vault or changes the encrypted index name.
    Component {
        id: vaultRenameDialogComponent

        Dialog {
            id: vaultRenameDialog
            title: i18n.tr("Rename vault")
            text: i18n.tr("Change the name shown on the landing page.")

            TextField {
                id: renameVaultDisplayNameField
                width: parent.width
                text: root.pendingRenameVaultName
                placeholderText: i18n.tr("Display name")
                maximumLength: 80
            }
            Label {
                width: parent.width
                visible: root.vaultRenameMessage.length > 0
                wrapMode: Text.WordWrap
                text: root.vaultRenameMessage
                color: theme.palette.normal.negative
            }
            Button {
                width: parent.width
                text: i18n.tr("Save")
                enabled: renameVaultDisplayNameField.text.trim().length > 0 &&
                         renameVaultDisplayNameField.text.trim() !== root.pendingRenameVaultName
                onClicked: {
                    if (VaultManager.renameVaultDisplayName(
                                root.pendingRenameVaultId,
                                renameVaultDisplayNameField.text.trim())) {
                        root.pendingRenameVaultName = renameVaultDisplayNameField.text.trim()
                        root.pendingRenameVaultId = ""
                        root.vaultRenameMessage = ""
                        root.vaultRenameDialogObject = null
                        PopupUtils.close(vaultRenameDialog)
                    } else {
                        root.vaultRenameMessage = VaultManager.lastError
                    }
                }
            }
            Button {
                width: parent.width
                text: i18n.tr("Cancel")
                onClicked: {
                    root.pendingRenameVaultId = ""
                    root.pendingRenameVaultName = ""
                    root.vaultRenameMessage = ""
                    root.vaultRenameDialogObject = null
                    PopupUtils.close(vaultRenameDialog)
                }
            }
            Component.onDestruction: {
                root.pendingRenameVaultId = ""
                root.pendingRenameVaultName = ""
                root.vaultRenameMessage = ""
                root.vaultRenameDialogObject = null
            }
        }
    }


    // Header colours are cosmetic public metadata; the picker offers only a
    // small fixed palette and never changes the encrypted vault contents.
    Component {
        id: vaultColourDialogComponent

        Dialog {
            id: vaultColourDialog
            title: i18n.tr("Choose vault colour")
            text: i18n.tr("Select a colour for this vault's header.")

            GridLayout {
                width: parent.width
                columns: 3
                rowSpacing: units.gu(1)
                columnSpacing: units.gu(1)

                Repeater {
                    model: root.vaultHeaderPalette
                    delegate: Rectangle {
                        Layout.preferredWidth: units.gu(8)
                        Layout.preferredHeight: units.gu(8)
                        radius: units.gu(1.5)
                        color: modelData
                        border.width: 2
                        border.color: "#ffffff"

                        MouseArea {
                            anchors.fill: parent
                            onClicked: {
                                if (VaultManager.setVaultHeaderColor(
                                            root.pendingColourVaultId, modelData)) {
                                    root.pendingColourVaultId = ""
                                    root.colourPickerMessage = ""
                                    root.colourPickerDialogObject = null
                                    PopupUtils.close(vaultColourDialog)
                                } else {
                                    root.colourPickerMessage = VaultManager.lastError
                                }
                            }
                        }
                    }
                }
            }

            Label {
                width: parent.width
                visible: root.colourPickerMessage.length > 0
                wrapMode: Text.WordWrap
                text: root.colourPickerMessage
                color: theme.palette.normal.negative
            }
            Button {
                width: parent.width
                text: i18n.tr("Cancel")
                onClicked: {
                    root.pendingColourVaultId = ""
                    root.colourPickerMessage = ""
                    root.colourPickerDialogObject = null
                    PopupUtils.close(vaultColourDialog)
                }
            }
            Component.onDestruction: {
                root.pendingColourVaultId = ""
                root.colourPickerMessage = ""
                root.colourPickerDialogObject = null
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

    // Settings is maintained in its own QML file so storage controls stay
    // separate from the landing-page navigation and About information.
    Component {
        id: settingsDialogComponent
        Pages.Settings {}
    }

    // About contains application identity and version information only.
    Component {
        id: aboutDialogComponent

        Dialog {
            id: aboutDialog
            title: i18n.tr("About Stronghold")
            text: i18n.tr("Version %1").arg(Qt.application.version)

            Button {
                width: parent.width
                text: i18n.tr("Close")
                onClicked: PopupUtils.close(aboutDialog)
            }
        }
    }

    Connections {
        target: VaultManager
        onLastErrorChanged: {
            if (VaultManager.lastError.length > 0)
                root.showErrorNotification(VaultManager.lastError)
        }
        onImportProgressChanged: {
            if (!root.startingQueuedFileImport &&
                    !VaultManager.importInProgress &&
                    root.pendingFileImportQueue.length > 0) {
                if (VaultManager.lastError.length > 0) {
                    root.pendingFileImportFailures++
                    if (root.pendingFileImportError.length === 0)
                        root.pendingFileImportError = VaultManager.lastError
                }
                queuedFileImportTimer.start()
            }
        }
    }

    Rectangle {
        id: errorNotification
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.bottom
        anchors.bottomMargin: units.gu(2)
        width: Math.min(parent.width - units.gu(4), units.gu(42))
        height: errorNotificationLabel.implicitHeight + units.gu(3)
        radius: units.gu(1)
        color: "#E52B1F1F"
        border.color: "#FF7777"
        z: 5000
        visible: opacity > 0
        opacity: root.errorNotificationText.length > 0 && !root.errorNotificationFading ? 1 : 0
        Behavior on opacity { NumberAnimation { duration: 350; easing.type: Easing.OutCubic } }
        Label {
            id: errorNotificationLabel
            anchors.fill: parent
            anchors.margins: units.gu(1.5)
            text: root.errorNotificationText
            color: "white"
            wrapMode: Text.WordWrap
            horizontalAlignment: Text.AlignHCenter
        }
    }

    Component.onCompleted: VaultManager.refreshVaults()
}
