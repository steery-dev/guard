#if os(macOS)
import AppKit
import Foundation
import SteeryGuardBridge
import SwiftUI

/// In-memory Guard secret store backing all 8 closed `SecureField` replacements.
/// Secrets stay strictly inside Public Guard RAM and are referenced by locked `SteeryUI`
/// solely through opaque `UUID` handles.
public final class GuardSecretVault: @unchecked Sendable {
    private struct Entry {
        var value: String
        let kind: String
        let allowedHosts: [String]
        let expiresAt: Date
    }

    private let lock = NSLock()
    private var entries: [UUID: Entry] = [:]

    public init() {}

    public func store(
        secret: String,
        kind: String,
        allowedHosts: [String] = [],
        ttlSeconds: TimeInterval = 900
    ) -> GuardSecretInputResult {
        let id = UUID()
        lock.lock()
        entries[id] = Entry(
            value: secret,
            kind: kind,
            allowedHosts: allowedHosts,
            expiresAt: Date().addingTimeInterval(ttlSeconds)
        )
        lock.unlock()
        return GuardSecretInputResult(secretHandle: id, labelHint: "Given")
    }

    public func consume(handle: UUID) -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard let entry = entries.removeValue(forKey: handle) else { return nil }
        if Date() > entry.expiresAt { return nil }
        return entry.value
    }

    public func peek(handle: UUID) -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard let entry = entries[handle] else { return nil }
        if Date() > entry.expiresAt {
            entries.removeValue(forKey: handle)
            return nil
        }
        return entry.value
    }

    public func pruneExpired() {
        let now = Date()
        lock.lock()
        entries = entries.filter { $0.value.expiresAt >= now }
        lock.unlock()
    }
}

/// Non-spoofable Guard-owned Secret Entry Panel replacing all 8 `SecureField` inputs in closed `SteeryUI`.
/// Protected by `WindowOverlapWatchdog`; returns only `{ secretHandle, labelHint: "Given" }` to `SteeryUI`.
@MainActor
public final class GuardSecretEntryController {
    private let vault: GuardSecretVault
    private let watchdog = WindowOverlapWatchdog()
    private var panel: NSPanel?

    public init(vault: GuardSecretVault) {
        self.vault = vault
    }

    public func promptSecret(_ request: GuardSecretInputRequest) async -> GuardSecretInputResult? {
        await withCheckedContinuation { cont in
            var resumed = false
            let finish: @MainActor (GuardSecretInputResult?) -> Void = { [weak self] result in
                guard !resumed else { return }
                resumed = true
                self?.watchdog.stop()
                self?.panel?.orderOut(nil)
                self?.panel = nil
                cont.resume(returning: result)
            }

            let panel = NSPanel(
                contentRect: NSRect(x: 0, y: 0, width: 420, height: 210),
                styleMask: [.titled, .closable],
                backing: .buffered,
                defer: false
            )
            panel.title = "Steery Guard — Enter Secret"
            panel.level = .modalPanel
            panel.isFloatingPanel = true
            panel.hidesOnDeactivate = false

            let view = GuardSecretEntryView(
                request: request,
                onSave: { secretText in
                    guard !secretText.isEmpty else {
                        finish(nil)
                        return
                    }
                    let result = self.vault.store(
                        secret: secretText,
                        kind: request.kind,
                        allowedHosts: request.allowedHosts
                    )
                    finish(result)
                },
                onCancel: { finish(nil) }
            )
            panel.contentViewController = NSHostingController(rootView: view)
            self.panel = panel
            panel.center()
            panel.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)

            if watchdog.detectOverlap(above: panel) != nil {
                finish(nil)
                return
            }
            watchdog.startMonitoring(window: panel) { _ in
                finish(nil)
            }
        }
    }
}

private struct GuardSecretEntryView: View {
    let request: GuardSecretInputRequest
    let onSave: (String) -> Void
    let onCancel: () -> Void
    @State private var secretValue: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Image(systemName: "lock.shield.fill")
                    .foregroundStyle(Color.accentColor)
                Text(request.label)
                    .font(.headline)
                Spacer()
                Text("GUARD ONLY")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
            }

            Text("Captured strictly inside Public Guard RAM and sealed before sending. Closed UI receives only an opaque handle.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            SecureField(request.placeholder, text: $secretValue)
                .textFieldStyle(.roundedBorder)
                .onSubmit { submit() }

            if !request.allowedHosts.isEmpty {
                Text("Allowed hosts: \(request.allowedHosts.joined(separator: ", "))")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            HStack {
                Spacer()
                Button("Cancel") {
                    secretValue = ""
                    onCancel()
                }
                .keyboardShortcut(.cancelAction)
                Button("Seal in Guard") {
                    submit()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(secretValue.isEmpty)
            }
        }
        .padding(18)
        .frame(width: 420)
    }

    private func submit() {
        let captured = secretValue
        secretValue = ""
        onSave(captured)
    }
}
#endif
