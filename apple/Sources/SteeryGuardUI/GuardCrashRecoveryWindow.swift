#if os(macOS)
import AppKit
import Foundation
import SteeryGuardBridge
import SwiftUI

public struct GuardCrashReport: Sendable, Equatable {
    public let exitCode: Int32
    public let terminationSignal: Int32?
    public let summary: String
    public let meetingRecordingActive: Bool

    public init(
        exitCode: Int32,
        terminationSignal: Int32?,
        summary: String,
        meetingRecordingActive: Bool
    ) {
        self.exitCode = exitCode
        self.terminationSignal = terminationSignal
        self.summary = summary
        self.meetingRecordingActive = meetingRecordingActive
    }
}

/// Native Guard Crash Recovery Window owned by resident `SteeryGuard.app`.
/// Keeps running when locked `SteeryUI` crashes or is terminated by Seatbelt so active
/// meeting recordings stay alive uninterrupted.
@MainActor
public final class GuardCrashRecoveryController {
    private var window: NSWindow?

    public init() {}

    public func show(
        report: GuardCrashReport,
        onCheckUpdates: @escaping @MainActor () -> Void,
        onReopen: @escaping @MainActor () -> Void
    ) {
        window?.close()
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 240),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        win.title = "Steery UI Closed Unexpectedly"
        win.isReleasedWhenClosed = false
        win.contentViewController = NSHostingController(
            rootView: GuardCrashRecoveryView(
                report: report,
                onCheckUpdates: onCheckUpdates,
                onReopen: { [weak self] in
                    self?.window?.close()
                    self?.window = nil
                    onReopen()
                }
            )
        )
        self.window = win
        win.center()
        win.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
}

private struct GuardCrashRecoveryView: View {
    let report: GuardCrashReport
    let onCheckUpdates: () -> Void
    let onReopen: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.title2)
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Steery UI stopped while Public Guard stayed running")
                        .font(.headline)
                    Text(report.summary)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if report.meetingRecordingActive {
                HStack(spacing: 8) {
                    Circle()
                        .fill(.orange)
                        .frame(width: 8, height: 8)
                    Text("Your active meeting recording is still running safely inside Steery Guard.")
                        .font(.callout)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            }

            Spacer()

            HStack {
                Button("Check for updates") { onCheckUpdates() }
                Spacer()
                Button("Open again") { onReopen() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 460)
    }
}
#endif
