#if os(macOS)
import AppKit
import Foundation
import SteeryGuardBridge
import SwiftUI

public enum GuardUpdateDecision: Sendable, Equatable {
    case approved
    case deferred
    case busy
    case rejectedChecksFailed
}

/// Opt-in Manual Guard Update Approval sheet (`customer_approved_guard_updates`).
/// Displays clickable git commit + Cosign/SLSA/Rekor attestation links and green/red local
/// verification checks (external root signature, anti-rollback counter, SHA-256 match,
/// optional local confinement probe) before the user taps Approve.
@MainActor
public final class GuardUpdateApprovalController {
    private let touchID: TouchIDConfirmationController
    public let sheetGate: GuardInteractiveSheetGate
    private let watchdog = WindowOverlapWatchdog()
    private var panel: NSPanel?
    private var closeDelegate: GuardSheetCloseDelegate?

    public init(
        touchID: TouchIDConfirmationController = TouchIDConfirmationController(),
        sheetGate: GuardInteractiveSheetGate? = nil
    ) {
        self.touchID = touchID
        self.sheetGate = sheetGate ?? touchID.sheetGate
    }

    public func presentApproval(for model: GuardUpdateApprovalModel) async -> GuardUpdateDecision {
        guard model.allRequiredChecksPassed else {
            return .rejectedChecksFailed
        }

        guard sheetGate.tryAcquire(.updateApproval) else {
            return .busy
        }

        let userApproved: Bool
        do {
            defer { sheetGate.release(.updateApproval) }
            userApproved = await withCheckedContinuation { cont in
                var resumed = false
                let finish: @MainActor (Bool) -> Void = { [weak self] approved in
                    guard !resumed else { return }
                    resumed = true
                    self?.watchdog.stop()
                    self?.panel?.delegate = nil
                    self?.closeDelegate = nil
                    self?.panel?.orderOut(nil)
                    self?.panel = nil
                    cont.resume(returning: approved)
                }

                let panel = NSPanel(
                    contentRect: NSRect(x: 0, y: 0, width: 520, height: 380),
                    styleMask: [.titled, .closable],
                    backing: .buffered,
                    defer: false
                )
                panel.title = "Steery Guard — Manual Update Approval"
                panel.level = .modalPanel
                panel.isFloatingPanel = true

                let closeDelegate = GuardSheetCloseDelegate {
                    finish(false)
                }
                panel.delegate = closeDelegate
                self.closeDelegate = closeDelegate

                panel.contentViewController = NSHostingController(
                    rootView: GuardUpdateApprovalView(
                        model: model,
                        onApprove: { finish(true) },
                        onDefer: { finish(false) }
                    )
                )
                self.panel = panel
                panel.center()
                panel.makeKeyAndOrderFront(nil)
                NSApp.activate(ignoringOtherApps: true)

                if watchdog.detectOverlap(above: panel) != nil {
                    finish(false)
                    return
                }
                watchdog.startMonitoring(window: panel) { _ in
                    finish(false)
                }
            }
        }

        guard userApproved else { return .deferred }

        if model.requireTouchID {
            let bio = await touchID.requestApproval(
                GuardTouchIDApprovalRequest(
                    kind: .manualGuardUpdate,
                    cardTitle: "Approve Public Guard \(model.version)",
                    requester: "Steery Guard Updater",
                    reason: "Install signed slow-track Public Guard update (seq \(model.sequence)).",
                    exactCommand: "install guard \(model.version) @ \(model.gitCommit)",
                    scope: "Local Mac Guard binary",
                    chainHeadWords: "seq \(model.installedSequence) -> \(model.sequence)"
                )
            )
            switch bio {
            case .approved:
                return .approved
            case .busy:
                return .busy
            case .cancelled, .failed, .overlayTamperDetected:
                return .deferred
            }
        }
        return .approved
    }
}

private struct GuardUpdateApprovalView: View {
    let model: GuardUpdateApprovalModel
    let onApprove: () -> Void
    let onDefer: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Image(systemName: "checkmark.shield.fill")
                    .font(.title2)
                    .foregroundStyle(model.allRequiredChecksPassed ? .green : .red)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Public Guard \(model.version) ready")
                        .font(.headline)
                    Text("Manual Guard Update Approval mode is active (seq \(model.installedSequence) -> \(model.sequence))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Divider()

            VStack(alignment: .leading, spacing: 6) {
                Text("Source & Build Attestations")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                linkRow("Git commit", label: model.gitCommit, urlString: model.gitCommitURL)
                linkRow("Cosign / SLSA build attestation", label: model.attestationURL, urlString: model.attestationURL)
                linkRow("Public Rekor transparency log", label: model.rekorLogURL, urlString: model.rekorLogURL)
            }

            Divider()

            VStack(alignment: .leading, spacing: 6) {
                Text("Local Verification Checks")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                checkRow("External pinned-root signature", passed: model.rootSignatureOK)
                checkRow("Strict monotonic anti-rollback counter", passed: model.antiRollbackOK)
                checkRow("Binary SHA-256 matches signed manifest", passed: model.sha256OK)
                if let probeOK = model.localProbeOK {
                    checkRow("Local confinement self-probe", passed: probeOK)
                }
            }

            Spacer()

            HStack {
                Spacer()
                Button("Not Now") { onDefer() }
                    .keyboardShortcut(.cancelAction)
                Button(model.requireTouchID ? "Approve with Touch ID" : "Approve & Install") {
                    onApprove()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!model.allRequiredChecksPassed)
            }
        }
        .padding(20)
        .frame(width: 520)
    }

    private func linkRow(_ title: String, label: String, urlString: String) -> some View {
        HStack {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 190, alignment: .leading)
            if let url = URL(string: urlString) {
                Link(label, destination: url)
                    .font(.system(.caption, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
            } else {
                Text(label)
                    .font(.system(.caption, design: .monospaced))
            }
        }
    }

    private func checkRow(_ title: String, passed: Bool) -> some View {
        HStack(spacing: 8) {
            Image(systemName: passed ? "checkmark.circle.fill" : "xmark.octagon.fill")
                .foregroundStyle(passed ? .green : .red)
            Text(title)
                .font(.callout)
        }
    }
}
#endif
