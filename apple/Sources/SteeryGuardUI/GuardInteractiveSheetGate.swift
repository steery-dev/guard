#if os(macOS)
import AppKit
import Foundation

/// Single-flight gate serializing all Guard interactive modal/confirmation sheets across
/// Touch ID, hardware signing, Secret Entry, URL Consent, Manual Update Approval, and file pickers.
/// Concurrent requests fail closed immediately while any interactive Guard sheet is active so a
/// compromised locked `SteeryUI` peer cannot stack a benign decoy sheet over a high-privilege prompt.
@MainActor
public final class GuardInteractiveSheetGate {
    public enum Kind: String, Sendable, Equatable {
        case touchID = "touch_id"
        case hardwareSign = "hardware_sign"
        case secretEntry = "secret_entry"
        case urlConsent = "url_consent"
        case updateApproval = "update_approval"
        case filePicker = "file_picker"
    }

    public private(set) var activeKind: Kind?

    public var isBusy: Bool {
        activeKind != nil
    }

    public init() {}

    /// Claims exclusive interactive-sheet ownership or returns `false` if another sheet is active.
    public func tryAcquire(_ kind: Kind) -> Bool {
        guard activeKind == nil else { return false }
        activeKind = kind
        return true
    }

    /// Releases exclusive interactive-sheet ownership previously claimed with `kind`.
    public func release(_ kind: Kind) {
        if activeKind == kind {
            activeKind = nil
        }
    }
}

/// Ensures closing a closable Guard modal panel via its window close button always resumes
/// the awaiting continuation and releases `GuardInteractiveSheetGate`.
@MainActor
internal final class GuardSheetCloseDelegate: NSObject, NSWindowDelegate {
    private var onClose: (@MainActor () -> Void)?

    init(onClose: @escaping @MainActor () -> Void) {
        self.onClose = onClose
    }

    func windowWillClose(_ notification: Notification) {
        let cb = onClose
        onClose = nil
        cb?()
    }
}
#endif
