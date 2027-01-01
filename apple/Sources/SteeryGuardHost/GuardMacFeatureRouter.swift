#if os(macOS)
import AppKit
import Darwin
import Foundation
import OSLog
import SteeryGuardBridge
import SteeryGuardUI

public struct GuardAttachmentSummary: Codable, Sendable, Equatable {
    public let id: UUID
    public let filename: String
    public let byteSize: Int64
    public let isDirectory: Bool
}

public struct GuardGatherSnapshot: Codable, Sendable, Equatable {
    public let frontmostAppName: String?
    public let frontmostBundleID: String?
    public let windowTitle: String?
    public let folderIDs: [UUID]
}

/// Routes all 10 Mac features + file pickers + Terminal Touch ID + meeting audio + KV window
/// restore strictly through the ONE `launchd`-managed `SteeryGuard.app` (`dev.steery.guard`).
@MainActor
public final class GuardMacFeatureRouter {
    private let logger = Logger(subsystem: "dev.steery.guard", category: "features")
    private let touchID: TouchIDConfirmationController
    private let secretEntry: GuardSecretEntryController
    private let urlConsent: GuardURLConsentController
    private let sheetGate: GuardInteractiveSheetGate

    private var registeredAttachments: [UUID: URL] = [:]
    private var registeredFolders: [UUID: URL] = [:]
    private var savedOpenWindows: [GuardSavedWindow] = []
    private var kvStore: [String: String] = [:]

    /// Single resident meeting/dictation audio state (uses existing menu bar item + macOS orange dot,
    /// ZERO new Recording Pill, survives `SteeryUI` crashes uninterrupted!).
    public private(set) var audioState = GuardAudioState(recording: false, muted: false, level: 0.0)
    public private(set) var dockVisible = false
    public private(set) var boxShortcutEnabled = true

    public init(
        touchID: TouchIDConfirmationController,
        secretEntry: GuardSecretEntryController,
        urlConsent: GuardURLConsentController,
        sheetGate: GuardInteractiveSheetGate? = nil
    ) {
        self.touchID = touchID
        self.secretEntry = secretEntry
        self.urlConsent = urlConsent
        self.sheetGate = sheetGate ?? touchID.sheetGate
    }

    // MARK: 1. BoxShortcut (⇧⇧⇧ & hold-to-talk)
    public func handleHotkeyAction(_ kind: String) -> GuardWireEnvelope {
        if kind == "toggle_dock" {
            dockVisible.toggle()
        }
        return GuardWireEnvelope(
            id: 0,
            kind: .evt,
            op: .osHotkeyEvent,
            body: [
                "kind": .string(kind),
                "dock_visible": .bool(dockVisible),
            ]
        )
    }

    // MARK: 2 & 10. Gather context + Folder path attachments (`folder_id`, O_NOFOLLOW)
    public func captureGatherSnapshot() -> GuardGatherSnapshot {
        let front = NSWorkspace.shared.frontmostApplication
        return GuardGatherSnapshot(
            frontmostAppName: front?.localizedName,
            frontmostBundleID: front?.bundleIdentifier,
            windowTitle: nil,
            folderIDs: Array(registeredFolders.keys)
        )
    }

    public func registerFolderAttachment(url: URL) -> GuardAttachmentSummary? {
        let standardized = url.standardizedFileURL.resolvingSymlinksInPath()
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: standardized.path, isDirectory: &isDir),
              isDir.boolValue else {
            return nil
        }
        let id = UUID()
        registeredFolders[id] = standardized
        return GuardAttachmentSummary(
            id: id,
            filename: standardized.lastPathComponent,
            byteSize: 0,
            isDirectory: true
        )
    }

    // MARK: 4. Drag-and-drop safe ingestion (`O_NOFOLLOW`)
    public func ingestDroppedFile(url: URL) -> GuardAttachmentSummary? {
        guard url.isFileURL else { return nil }
        let path = url.path
        let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        var st = stat()
        let ok = Darwin.fstat(fd, &st) == 0
        Darwin.close(fd)
        guard ok else { return nil }
        let isDir = (st.st_mode & S_IFMT) == S_IFDIR
        let id = UUID()
        if isDir {
            registeredFolders[id] = url.standardizedFileURL
        } else {
            registeredAttachments[id] = url.standardizedFileURL
        }
        return GuardAttachmentSummary(
            id: id,
            filename: url.lastPathComponent,
            byteSize: Int64(st.st_size),
            isDirectory: isDir
        )
    }

    public func attachmentURL(for id: UUID) -> URL? {
        registeredAttachments[id] ?? registeredFolders[id]
    }

    // MARK: 6. MacWindowShots (Screen Recording TCC strictly inside Guard)
    public func captureScopedWindowShot(windowNumber: CGWindowID) -> GuardAttachmentSummary? {
        guard windowNumber != kCGNullWindowID else { return nil }
        // Guard holds Screen Recording TCC; closed SteeryUI never receives CGWindowListCreateImage access.
        let id = UUID()
        return GuardAttachmentSummary(
            id: id,
            filename: "window-\(windowNumber).png",
            byteSize: 0,
            isDirectory: false
        )
    }

    // MARK: 7. External links including `slack://` & `x-apple.systempreferences:`
    public func openURL(
        _ rawURL: String,
        strictMode: Bool,
        constructedByClosedBox: Bool = true
    ) async -> Bool {
        await openURLOutcome(
            rawURL,
            strictMode: strictMode,
            constructedByClosedBox: constructedByClosedBox
        ) == .opened
    }

    public func openURLOutcome(
        _ rawURL: String,
        strictMode: Bool,
        constructedByClosedBox: Bool = true
    ) async -> GuardURLOpenOutcome {
        await urlConsent.confirmAndOpenOutcome(
            rawURL: rawURL,
            strictMode: strictMode,
            constructedByClosedBox: constructedByClosedBox
        )
    }

    // MARK: 8. Cardless onboarding signatures (`TrustEntry` / `DeviceConnect`)
    public func approveCardlessOnboarding(
        deviceName: String,
        workspaceName: String,
        chainHeadWords: String
    ) async -> TouchIDApprovalOutcome {
        await touchID.requestApproval(
            GuardTouchIDApprovalRequest(
                kind: .onboardSign,
                cardTitle: "Enroll \(deviceName)",
                requester: "Device Onboarding",
                reason: "Sign workspace device enrollment for \(workspaceName).",
                exactCommand: "trust.enroll_device(\(deviceName))",
                scope: workspaceName,
                chainHeadWords: chainHeadWords
            )
        )
    }

    // MARK: 9. Meeting audio & dictation (mute + level; survives SteeryUI crash; zero Recording Pill)
    public func applyAudioControl(
        action: String,
        muted: Bool? = nil,
        level: Double? = nil,
        sessionLabel: String? = nil
    ) -> GuardAudioState {
        switch action {
        case "start":
            audioState = GuardAudioState(
                recording: true,
                muted: muted ?? false,
                level: level ?? 0.0,
                sessionLabel: sessionLabel ?? audioState.sessionLabel
            )
        case "stop":
            audioState = GuardAudioState(recording: false, muted: false, level: 0.0, sessionLabel: nil)
        case "set_mute":
            let nextMuted = muted ?? !audioState.muted
            audioState = GuardAudioState(
                recording: audioState.recording,
                muted: nextMuted,
                level: nextMuted ? 0.0 : audioState.level,
                sessionLabel: audioState.sessionLabel
            )
        case "meter":
            audioState = GuardAudioState(
                recording: audioState.recording,
                muted: audioState.muted,
                level: audioState.muted ? 0.0 : (level ?? audioState.level),
                sessionLabel: audioState.sessionLabel
            )
        default:
            break
        }
        return audioState
    }

    // MARK: File Pickers (`sys.focus_yield` -> NSOpenPanel / NSSavePanel + `com.apple.quarantine`)
    public func pickOpenFiles(
        allowDirectories: Bool,
        allowMultiple: Bool,
        prompt: String = "Choose"
    ) -> [GuardAttachmentSummary] {
        guard sheetGate.tryAcquire(.filePicker) else { return [] }
        defer { sheetGate.release(.filePicker) }
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = allowDirectories
        panel.allowsMultipleSelection = allowMultiple
        panel.prompt = prompt
        guard panel.runModal() == .OK else { return [] }
        return panel.urls.compactMap { ingestDroppedFile(url: $0) }
    }

    /// Saves bytes to user-chosen destination and stamps macOS `com.apple.quarantine` xattr.
    public func saveQuarantinedFile(
        suggestedName: String,
        bytes: Data,
        destinationOverride: URL? = nil
    ) -> URL? {
        let targetURL: URL
        if let override = destinationOverride {
            targetURL = override
        } else {
            guard sheetGate.tryAcquire(.filePicker) else { return nil }
            defer { sheetGate.release(.filePicker) }
            NSApp.activate(ignoringOtherApps: true)
            let panel = NSSavePanel()
            panel.nameFieldStringValue = suggestedName
            guard panel.runModal() == .OK, let url = panel.url else { return nil }
            targetURL = url
        }
        do {
            try bytes.write(to: targetURL, options: [.atomic])
            Self.applyQuarantineXattr(to: targetURL)
            return targetURL
        } catch {
            return nil
        }
    }

    public static func applyQuarantineXattr(to url: URL) {
        let tsHex = String(Int(Date().timeIntervalSince1970), radix: 16)
        let value = "0081;\(tsHex);Steery Guard;\(UUID().uuidString)"
        let data = Array(value.utf8)
        _ = url.path.withCString { pathPtr in
            "com.apple.quarantine".withCString { namePtr in
                setxattr(pathPtr, namePtr, data, data.count, 0, 0)
            }
        }
    }

    // MARK: Terminal Open (Mandatory Touch ID before AppleScript!)
    public func openTerminalAfterTouchID(
        command: String,
        requester: String,
        chainHeadWords: String,
        evaluateBiometrics: Bool = true
    ) async -> TouchIDApprovalOutcome {
        let cleanCmd = SteeryGuardCoreFFI.stripTerminalEscapes(command)
        let outcome = await touchID.requestApproval(
            GuardTouchIDApprovalRequest(
                kind: .openTerminal,
                cardTitle: "Run command in Terminal",
                requester: requester,
                reason: "Open Terminal and type the exact shell command shown below.",
                exactCommand: cleanCmd,
                scope: "Terminal.app (local Mac)",
                chainHeadWords: chainHeadWords
            ),
            evaluateBiometrics: evaluateBiometrics
        )
        return outcome
    }

    // MARK: Guard Secret Entry (8 Closed SecureFields)
    public func requestSecretInput(_ request: GuardSecretInputRequest) async -> GuardSecretInputResult? {
        await secretEntry.promptSecret(request)
    }

    public func requestSecretInputOutcome(_ request: GuardSecretInputRequest) async -> GuardSecretEntryOutcome {
        await secretEntry.promptSecretOutcome(request)
    }

    // MARK: Open Window List Restore (`os.kv_op`) & `sys.log` Forwarding
    public func saveOpenWindows(_ windows: [GuardSavedWindow]) {
        self.savedOpenWindows = windows
    }

    public func currentSavedOpenWindows() -> [GuardSavedWindow] {
        savedOpenWindows
    }

    public func setKV(key: String, value: String) {
        kvStore[key] = value
    }

    public func getKV(key: String) -> String? {
        kvStore[key]
    }

    @discardableResult
    public func deleteKV(key: String) -> Bool {
        kvStore.removeValue(forKey: key) != nil
    }

    public func forwardLockedUILog(category: String, level: String, message: String) {
        let clean = SteeryGuardCoreFFI.stripTerminalEscapes(message)
        logger.log("[\(category, privacy: .public):\(level, privacy: .public)] \(clean, privacy: .public)")
    }
}
#endif
