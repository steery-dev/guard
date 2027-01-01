#if os(macOS)
import AppKit
import Foundation
import LocalAuthentication
import SteeryGuardBridge
import SwiftUI

public enum TouchIDApprovalOutcome: Sendable, Equatable {
    case approved
    case cancelled
    case busy
    case failed(String)
    case overlayTamperDetected(OverlappingWindowHit)
}

/// Overlay-proof WYSIWYS Touch ID confirmation panel owned strictly by Public Guard.
/// Preserves clear approval context (card title, requester, plain reason, exact command,
/// scope, and 8-word chain head) beside Apple's native Touch ID dialog and starts biometric
/// evaluation immediately on show with zero extra click.
@MainActor
public final class TouchIDConfirmationController {
    public let sheetGate: GuardInteractiveSheetGate
    private let watchdog = WindowOverlapWatchdog()
    private var panel: NSPanel?
    private var activeContext: LAContext?
    private var lastTamperHit: OverlappingWindowHit?
    #if DEBUG
    /// DEBUG-only test hook allowing headless self-verification to inspect the exact
    /// `GuardTouchIDApprovalRequest` passed into `TouchIDConfirmationController` and simulate
    /// approval, cancellation, or overlay tamper without hardware Touch ID prompts.
    public var debugApprovalHandler: (@MainActor (GuardTouchIDApprovalRequest) async -> TouchIDApprovalOutcome)?
    #endif

    public init(sheetGate: GuardInteractiveSheetGate = GuardInteractiveSheetGate()) {
        self.sheetGate = sheetGate
    }

    /// Presents the non-activating Guard confirmation panel and runs 3-moment overlap verification
    /// alongside immediate `LAContext` biometric evaluation.
    /// Fails closed with `.busy` if any Guard interactive confirmation sheet is already active.
    public func requestApproval(
        _ request: GuardTouchIDApprovalRequest,
        evaluateBiometrics: Bool = true
    ) async -> TouchIDApprovalOutcome {
        guard sheetGate.tryAcquire(.touchID) else {
            return .busy
        }
        defer {
            cleanup()
            sheetGate.release(.touchID)
        }
        #if DEBUG
        if let handler = debugApprovalHandler {
            return await handler(request)
        }
        #endif
        lastTamperHit = nil
        let panel = makeNonActivatingPanel(for: request)
        self.panel = panel
        panel.center()
        panel.orderFrontRegardless()

        // Moment 1: Pre-show overlap check.
        if let hit = watchdog.detectOverlap(above: panel) {
            return .overlayTamperDetected(hit)
        }

        // Moment 2: Pre-Touch ID overlap check after compositor commits window frame.
        try? await Task.sleep(nanoseconds: 35_000_000)
        if let hit = watchdog.detectOverlap(above: panel) {
            return .overlayTamperDetected(hit)
        }

        guard evaluateBiometrics else {
            return .approved
        }

        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        self.activeContext = context

        // Moment 3: 50 ms continuous overlap check during Touch ID wait.
        watchdog.startMonitoring(window: panel) { [weak self] hit in
            self?.lastTamperHit = hit
            self?.activeContext?.invalidate()
        }

        let reason = request.sanitizedLocalizedReason
        let outcome: TouchIDApprovalOutcome = await withCheckedContinuation { cont in
            var authError: NSError?
            let policy: LAPolicy = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError)
                ? .deviceOwnerAuthenticationWithBiometrics
                : .deviceOwnerAuthentication

            context.evaluatePolicy(policy, localizedReason: reason) { [weak self] success, error in
                let errMsg = error?.localizedDescription ?? "Biometric check failed"
                let isCancel = (error as? LAError).map {
                    $0.code == .userCancel || $0.code == .appCancel || $0.code == .systemCancel
                } ?? false
                Task { @MainActor in
                    if let hit = self?.lastTamperHit
                        ?? self?.panel.flatMap({ self?.watchdog.detectOverlap(above: $0) }) {
                        cont.resume(returning: .overlayTamperDetected(hit))
                        return
                    }
                    if success {
                        cont.resume(returning: .approved)
                    } else if isCancel {
                        cont.resume(returning: .cancelled)
                    } else {
                        cont.resume(returning: .failed(errMsg))
                    }
                }
            }
        }

        return outcome
    }

    private func cleanup() {
        watchdog.stop()
        activeContext?.invalidate()
        activeContext = nil
        panel?.orderOut(nil)
        panel = nil
    }

    private func makeNonActivatingPanel(for request: GuardTouchIDApprovalRequest) -> NSPanel {
        let panel = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 310),
            styleMask: [.nonactivatingPanel, .titled, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        panel.title = "Steery Guard — Confirm with Touch ID"
        panel.level = .modalPanel
        panel.isFloatingPanel = true
        panel.hidesOnDeactivate = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.contentViewController = NSHostingController(rootView: TouchIDApprovalCardView(request: request))
        return panel
    }
}

private struct TouchIDApprovalCardView: View {
    let request: GuardTouchIDApprovalRequest

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: "touchid")
                    .font(.title2)
                    .foregroundStyle(Color.accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text(request.cardTitle)
                        .font(.headline)
                    Text("Requested by \(request.requester)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Text("PUBLIC GUARD")
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.accentColor.opacity(0.15), in: Capsule())
            }

            Divider()

            VStack(alignment: .leading, spacing: 6) {
                row("Reason", request.reason)
                row("Exact action", request.exactCommand, mono: true)
                row("Scope", request.scope)
                row("Chain head", request.chainHeadWords, mono: true)
            }

            Spacer(minLength: 4)

            Text("Touch ID prompt active. Closed UI cannot view, modify, or cover this confirmation.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(18)
        .frame(width: 460)
    }

    private func row(_ label: String, _ value: String, mono: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Text(value)
                .font(mono ? .system(.caption, design: .monospaced) : .callout)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}
#endif
