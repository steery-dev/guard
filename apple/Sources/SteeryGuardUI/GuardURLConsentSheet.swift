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

    public static let maxVerifiedURLs = 1024

    private let lock = NSLock()
    private var alwaysAllowedHosts: Set<String> = []
    private var verifiedURLs: Set<String> = []
    private var verifiedURLOrder: [String] = []
    private var knownGitHubLinearPaths: [(host: String, path: String)] = []

    public init() {}

    private static func hasControlCharacters(_ raw: String) -> Bool {
        raw.utf8.contains { $0 < 0x20 || $0 == 0x7F }
    }

    private static func canonicalizeURL(_ rawURL: String) -> (normalized: String, url: URL, scheme: String)? {
        guard !hasControlCharacters(rawURL),
              let url = URL(string: rawURL),
              let scheme = url.scheme?.lowercased(),
              allowedSchemes.contains(scheme),
              var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return nil
        }
        components.scheme = scheme
        if let host = components.host {
            components.host = host.lowercased()
        }
        guard let normalized = components.string else { return nil }
        return (normalized, url, scheme)
    }

    public func allowHostAlways(_ host: String) {
        lock.lock()
        alwaysAllowedHosts.insert(host.lowercased())
        lock.unlock()
    }

    /// Records a URL extracted by Guard itself from a Guard-decrypted payload into Guard's bounded
    /// verified URL set (and shortened GitHub/Linear prefix cache when applicable).
    /// Schemes that always require explicit consent (`x-apple.systempreferences`, `slack`) are never recorded.
    public func recordTrustedServerLink(_ rawURL: String) {
        guard let (normalized, url, scheme) = Self.canonicalizeURL(rawURL),
              scheme != "x-apple.systempreferences",
              scheme != "slack" else {
            return
        }
        lock.lock()
        if !verifiedURLs.contains(normalized) {
            if verifiedURLOrder.count >= Self.maxVerifiedURLs {
                let evicted = verifiedURLOrder.removeFirst()
                verifiedURLs.remove(evicted)
            }
            verifiedURLOrder.append(normalized)
            verifiedURLs.insert(normalized)
        }
        if (scheme == "https" || scheme == "http"),
           url.user == nil,
           url.password == nil,
           let host = url.host?.lowercased(),
           host == "github.com" || host == "linear.app" {
            let cleanPath = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            if !cleanPath.isEmpty {
                if knownGitHubLinearPaths.count >= Self.maxVerifiedURLs {
                    knownGitHubLinearPaths.removeFirst()
                }
                knownGitHubLinearPaths.append((host: host, path: cleanPath))
            }
        }
        lock.unlock()
    }

    /// Returns `true` strictly if `rawURL` matches an exact canonical URL previously recorded by
    /// Guard itself from a Guard-decrypted payload.
    public func isGuardVerifiedURL(_ rawURL: String) -> Bool {
        guard let (normalized, _, scheme) = Self.canonicalizeURL(rawURL),
              scheme != "x-apple.systempreferences",
              scheme != "slack" else {
            return false
        }
        lock.lock()
        let ok = verifiedURLs.contains(normalized)
        lock.unlock()
        return ok
    }

    /// Evaluates whether `rawURL` can open immediately or requires Guard's verbatim Full-URL Consent Sheet.
    /// Defaults to fail-closed (`constructedByClosedBox == true`): URLs constructed by the closed box
    /// NEVER auto-open via `steery://`, `alwaysAllowedHosts`, or shortened-path match.
    public func evaluate(
        _ rawURL: String,
        strictMode: Bool,
        constructedByClosedBox: Bool = true
    ) -> GuardURLDecision {
        guard !Self.hasControlCharacters(rawURL) else {
            return .deny("URL contains control characters")
        }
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

        // Shortened GitHub/Linear path with zero query, fragment, or userinfo opens cleanly without re-prompting.
        if !constructedByClosedBox,
           (host == "github.com" || host == "linear.app"),
           (url.query == nil || url.query?.isEmpty == true),
           (url.fragment == nil || url.fragment?.isEmpty == true),
           url.user == nil,
           url.password == nil {
            let candidate = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            if !candidate.isEmpty,
               knownPaths.contains(where: { $0.host == host && ($0.path == candidate || $0.path.hasPrefix(candidate + "/")) }) {
                return .allow(url)
            }
        }

        return .prompt(url, host: host)
    }
}

public enum GuardURLOpenOutcome: Sendable, Equatable {
    case opened
    case cancelled
    case denied(String)
    case busy
    case overlayTamperDetected(OverlappingWindowHit)
}

@MainActor
public final class GuardURLConsentController {
    private let policy: GuardURLPolicyStore
    public let sheetGate: GuardInteractiveSheetGate
    private let watchdog = WindowOverlapWatchdog()
    private var panel: NSPanel?
    private var closeDelegate: GuardSheetCloseDelegate?

    /// Optional hooks used solely by non-interactive self-verification harnesses; production
    /// leaves both `nil` so real consent sheets and `NSWorkspace.shared.open` run.
    public var consentPresenter: (@MainActor (URL, String, Bool) async -> (approved: Bool, alwaysAllowHost: Bool))?
    public var urlOpener: (@MainActor (URL) -> Bool)?

    public init(
        policy: GuardURLPolicyStore,
        sheetGate: GuardInteractiveSheetGate = GuardInteractiveSheetGate()
    ) {
        self.policy = policy
        self.sheetGate = sheetGate
    }

    public func confirmAndOpen(
        rawURL: String,
        strictMode: Bool,
        constructedByClosedBox: Bool = true
    ) async -> Bool {
        await confirmAndOpenOutcome(
            rawURL: rawURL,
            strictMode: strictMode,
            constructedByClosedBox: constructedByClosedBox
        ) == .opened
    }

    public func confirmAndOpenOutcome(
        rawURL: String,
        strictMode: Bool,
        constructedByClosedBox: Bool = true
    ) async -> GuardURLOpenOutcome {
        switch policy.evaluate(rawURL, strictMode: strictMode, constructedByClosedBox: constructedByClosedBox) {
        case .allow(let url):
            guard !sheetGate.isBusy else { return .busy }
            return (urlOpener?(url) ?? NSWorkspace.shared.open(url)) ? .opened : .cancelled
        case .deny(let reason):
            return .denied(reason)
        case .prompt(let url, let host):
            guard sheetGate.tryAcquire(.urlConsent) else {
                return .busy
            }
            defer {
                sheetGate.release(.urlConsent)
            }
            let scheme = url.scheme?.lowercased() ?? ""
            let allowAlwaysOption = !strictMode
                && scheme != "steery"
                && scheme != "slack"
                && scheme != "x-apple.systempreferences"
            let decision: SheetDecision
            if let presenter = consentPresenter {
                let res = await presenter(url, host, allowAlwaysOption)
                decision = res.approved ? .approved(alwaysAllowHost: res.alwaysAllowHost) : .cancelled
            } else {
                decision = await presentSheet(url: url, host: host, allowAlwaysOption: allowAlwaysOption)
            }
            switch decision {
            case .approved(let alwaysAllowHost):
                if alwaysAllowHost && allowAlwaysOption {
                    policy.allowHostAlways(host)
                }
                return (urlOpener?(url) ?? NSWorkspace.shared.open(url)) ? .opened : .cancelled
            case .cancelled:
                return .cancelled
            case .overlayTamperDetected(let hit):
                return .overlayTamperDetected(hit)
            }
        }
    }

    private enum SheetDecision: Sendable, Equatable {
        case approved(alwaysAllowHost: Bool)
        case cancelled
        case overlayTamperDetected(OverlappingWindowHit)
    }

    private func presentSheet(
        url: URL,
        host: String,
        allowAlwaysOption: Bool
    ) async -> SheetDecision {
        await withCheckedContinuation { cont in
            var resumed = false
            let finish: @MainActor (SheetDecision) -> Void = { [weak self] decision in
                guard !resumed else { return }
                resumed = true
                self?.watchdog.stop()
                self?.panel?.delegate = nil
                self?.closeDelegate = nil
                self?.panel?.orderOut(nil)
                self?.panel = nil
                cont.resume(returning: decision)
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

            let closeDelegate = GuardSheetCloseDelegate {
                finish(.cancelled)
            }
            panel.delegate = closeDelegate
            self.closeDelegate = closeDelegate

            panel.contentViewController = NSHostingController(
                rootView: GuardURLConsentView(
                    urlString: url.absoluteString,
                    host: host,
                    allowAlwaysOption: allowAlwaysOption,
                    onApprove: { always in finish(.approved(alwaysAllowHost: always)) },
                    onCancel: { finish(.cancelled) }
                )
            )
            self.panel = panel
            panel.center()
            panel.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)

            if let hit = watchdog.detectOverlap(above: panel) {
                finish(.overlayTamperDetected(hit))
                return
            }
            watchdog.startMonitoring(window: panel) { hit in
                finish(.overlayTamperDetected(hit))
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
