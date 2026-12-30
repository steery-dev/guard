#if os(macOS)
import AppKit
import Foundation
import SteeryGuardBridge
import SwiftUI

public enum GuardURLDecision: Sendable, Equatable {
    case allow(URL)
    case prompt(URL, host: String)
    case deny(String)
}

/// Per-host full-URL consent policy replacing `KnownLinkSet`.
/// Allows `https`, `http`, `mailto`, `steery`, `slack`, and `x-apple.systempreferences`.
/// Automatically allows shortened paths of known GitHub/Linear links (same host, path prefix, zero query).
public final class GuardURLPolicyStore: @unchecked Sendable {
    public static let allowedSchemes: Set<String> = [
        "https",
        "http",
        "mailto",
        "steery",
        "slack",
        "x-apple.systempreferences",
    ]

    private let lock = NSLock()
    private var alwaysAllowedHosts: Set<String> = []
    private var knownGitHubLinearPaths: [(host: String, path: String)] = []

    public init() {}

    public func allowHostAlways(_ host: String) {
        lock.lock()
        alwaysAllowedHosts.insert(host.lowercased())
        lock.unlock()
    }

    public func recordTrustedServerLink(_ rawURL: String) {
        guard let url = URL(string: rawURL),
              let host = url.host?.lowercased(),
              host == "github.com" || host == "linear.app" else {
            return
        }
        let cleanPath = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !cleanPath.isEmpty else { return }
        lock.lock()
        knownGitHubLinearPaths.append((host: host, path: cleanPath))
        lock.unlock()
    }

    /// Evaluates whether `rawURL` can open immediately or requires Guard's verbatim Full-URL Consent Sheet.
    /// URLs constructed by the closed box (`constructedByClosedBox == true`) NEVER auto-open via shortened-path match.
    public func evaluate(
        _ rawURL: String,
        strictMode: Bool,
        constructedByClosedBox: Bool = false
    ) -> GuardURLDecision {
        guard let url = URL(string: rawURL),
              let scheme = url.scheme?.lowercased() else {
            return .deny("Malformed URL")
        }
        guard Self.allowedSchemes.contains(scheme) else {
            return .deny("URL scheme '\(scheme)' is blocked by Public Guard")
        }

        if scheme == "steery" {
            if constructedByClosedBox || strictMode {
                return .prompt(url, host: scheme)
            }
            return .allow(url)
        }
        if scheme == "x-apple.systempreferences" || scheme == "slack" {
            return .prompt(url, host: scheme)
        }

        let host = (url.host ?? scheme).lowercased()
        lock.lock()
        let isHostAllowed = alwaysAllowedHosts.contains(host)
        let knownPaths = knownGitHubLinearPaths
        lock.unlock()

        if !constructedByClosedBox && isHostAllowed && !strictMode {
            return .allow(url)
        }

        // Shortened GitHub/Linear path with zero query string opens cleanly without re-prompting.
        if !constructedByClosedBox,
           (host == "github.com" || host == "linear.app"),
           (url.query == nil || url.query?.isEmpty == true) {
            let candidate = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            if !candidate.isEmpty,
               knownPaths.contains(where: { $0.host == host && ($0.path == candidate || $0.path.hasPrefix(candidate + "/")) }) {
                return .allow(url)
            }
        }

        return .prompt(url, host: host)
    }
}

@MainActor
public final class GuardURLConsentController {
    private let policy: GuardURLPolicyStore
    private let watchdog = WindowOverlapWatchdog()
    private var panel: NSPanel?

    public init(policy: GuardURLPolicyStore) {
        self.policy = policy
    }

    public func confirmAndOpen(
        rawURL: String,
        strictMode: Bool,
        constructedByClosedBox: Bool = false
    ) async -> Bool {
        switch policy.evaluate(rawURL, strictMode: strictMode, constructedByClosedBox: constructedByClosedBox) {
        case .allow(let url):
            return NSWorkspace.shared.open(url)
        case .deny:
            return false
        case .prompt(let url, let host):
            let decision = await presentSheet(url: url, host: host, allowAlwaysOption: !strictMode)
            guard decision.approved else { return false }
            if decision.alwaysAllowHost {
                policy.allowHostAlways(host)
            }
            return NSWorkspace.shared.open(url)
        }
    }

    private func presentSheet(
        url: URL,
        host: String,
        allowAlwaysOption: Bool
    ) async -> (approved: Bool, alwaysAllowHost: Bool) {
        await withCheckedContinuation { cont in
            var resumed = false
            let finish: @MainActor (Bool, Bool) -> Void = { [weak self] approved, always in
                guard !resumed else { return }
                resumed = true
                self?.watchdog.stop()
                self?.panel?.orderOut(nil)
                self?.panel = nil
                cont.resume(returning: (approved, always))
            }

            let panel = NSPanel(
                contentRect: NSRect(x: 0, y: 0, width: 470, height: 220),
                styleMask: [.titled, .closable],
                backing: .buffered,
                defer: false
            )
            panel.title = "Steery Guard — Open External Link"
            panel.level = .modalPanel
            panel.isFloatingPanel = true

            panel.contentViewController = NSHostingController(
                rootView: GuardURLConsentView(
                    urlString: url.absoluteString,
                    host: host,
                    allowAlwaysOption: allowAlwaysOption,
                    onApprove: { always in finish(true, always) },
                    onCancel: { finish(false, false) }
                )
            )
            self.panel = panel
            panel.center()
            panel.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)

            if watchdog.detectOverlap(above: panel) != nil {
                finish(false, false)
                return
            }
            watchdog.startMonitoring(window: panel) { _ in
                finish(false, false)
            }
        }
    }
}

private struct GuardURLConsentView: View {
    let urlString: String
    let host: String
    let allowAlwaysOption: Bool
    let onApprove: (Bool) -> Void
    let onCancel: () -> Void
    @State private var alwaysAllow = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Open this exact URL?")
                .font(.headline)

            Text(urlString)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.secondary.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))

            if allowAlwaysOption {
                Toggle("Always allow \(host)", isOn: $alwaysAllow)
                    .font(.callout)
            }

            HStack {
                Spacer()
                Button("Cancel") { onCancel() }
                    .keyboardShortcut(.cancelAction)
                Button("Open Link") { onApprove(alwaysAllow) }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(18)
        .frame(width: 470)
    }
}
#endif
