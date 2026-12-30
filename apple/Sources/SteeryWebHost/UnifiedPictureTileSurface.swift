#if os(macOS)
import AppKit
import CryptoKit
import Foundation
import SteeryGuardBridge
import WebKit

public struct RenderedSurfaceTile {
    public let metadata: GuardPictureTileMetadata
    public let readOnlyFD: Int32
}

public struct HoverHitResult: Codable, Sendable, Equatable {
    public let hit: Bool
    public let label: String?
    public let detail: String?
    public let itemID: String?
}

/// Unified Inline Picture-Tile Surface + Standalone Interactive Windows inside keyless `SteeryWebHost.app`.
/// Settled by the macOS 27.0.1 `EXHostViewController` empirical probe (`experiments/mac-exhost-inline-probe`):
/// - Inline Mermaid, unified web charts (preserving `intent/ui/design-system.md`), card visuals, and
///   inline pages render offscreen into Retina PNG picture tiles handed to `SteeryUI` via `SCM_RIGHTS` RO FDs.
/// - `SteeryUI` owns 100% of vertical scroll (zero wheel forwarding!).
/// - Charts & visuals support `onHover` hit-testing by coordinates without live pixel streaming.
/// - Clicking an interactive visual or page opens a live 120Hz airlocked standalone `SteeryWebHost` window.
@MainActor
public final class UnifiedPictureTileSurface: NSObject {
    private let airlock: LockdownWebAirlock
    private let onBridgeEvent: @MainActor (GuardWebBridgeEvent) -> Void

    private var offscreenViews: [String: (
        webView: WKWebView,
        scheme: GuardWebSchemeHandler,
        delegate: GuardAirlockNavigationDelegate
    )] = [:]
    private var standaloneWindows: [String: (
        window: NSWindow,
        webView: WKWebView,
        scheme: GuardWebSchemeHandler,
        delegate: GuardAirlockNavigationDelegate
    )] = [:]
    private var pendingNavigations: [ObjectIdentifier: CheckedContinuation<Void, Error>] = [:]

    public init(
        airlock: LockdownWebAirlock,
        onBridgeEvent: @escaping @MainActor (GuardWebBridgeEvent) -> Void = { _ in }
    ) {
        self.airlock = airlock
        self.onBridgeEvent = onBridgeEvent
        super.init()
    }

    /// Returns the fail-closed navigation/UI delegate attached to an offscreen surface, if present.
    public func offscreenAirlockDelegate(surfaceID: String) -> GuardAirlockNavigationDelegate? {
        guard let validatedID = try? LockdownWebAirlock.validateSurfaceID(surfaceID) else {
            return nil
        }
        return offscreenViews[validatedID]?.delegate
    }

    /// Returns `true` iff the offscreen `WKWebView` actively holds the retained airlock delegate as both
    /// `navigationDelegate` and `uiDelegate`.
    public func offscreenHasAirlockDelegates(surfaceID: String) -> Bool {
        guard let validatedID = try? LockdownWebAirlock.validateSurfaceID(surfaceID),
              let entry = offscreenViews[validatedID] else {
            return false
        }
        return entry.webView.navigationDelegate === entry.delegate
            && entry.webView.uiDelegate === entry.delegate
            && entry.webView.configuration.preferences.javaScriptCanOpenWindowsAutomatically == false
    }

    /// Returns the fail-closed navigation/UI delegate attached to a standalone window, if present.
    public func standaloneAirlockDelegate(windowID: String) -> GuardAirlockNavigationDelegate? {
        guard let validatedID = try? LockdownWebAirlock.validateSurfaceID(windowID) else {
            return nil
        }
        return standaloneWindows[validatedID]?.delegate
    }

    /// Returns `true` iff the standalone `WKWebView` actively holds the retained airlock delegate as both
    /// `navigationDelegate` and `uiDelegate`.
    public func standaloneHasAirlockDelegates(windowID: String) -> Bool {
        guard let validatedID = try? LockdownWebAirlock.validateSurfaceID(windowID),
              let entry = standaloneWindows[validatedID] else {
            return false
        }
        return entry.webView.navigationDelegate === entry.delegate
            && entry.webView.uiDelegate === entry.delegate
            && entry.webView.configuration.preferences.javaScriptCanOpenWindowsAutomatically == false
    }

    /// Loads decrypted HTML into an airlocked offscreen `WKWebView`, takes a Retina PNG snapshot,
    /// and writes it into an unlinked strictly `O_RDONLY` FD ready for `SCM_RIGHTS` delivery.
    public func renderTileToReadOnlyFD(
        surfaceID: String,
        html: String,
        widthPx: Int,
        heightPx: Int,
        scale: Double = 2.0
    ) async throws -> RenderedSurfaceTile {
        let validatedID = try LockdownWebAirlock.validateSurfaceID(surfaceID)
        let url = try LockdownWebAirlock.surfaceURL(surfaceID: validatedID)
        let scheme = GuardWebSchemeHandler(expectedSurfaceID: validatedID)
        scheme.register(path: "/index.html", data: Data(html.utf8))
        let validator = GuardBridgeMessageValidator(expectedSurfaceID: validatedID, onEvent: onBridgeEvent)
        let frame = NSRect(x: 0, y: 0, width: max(1, widthPx), height: max(1, heightPx))
        let (webView, delegate) = try airlock.makeAirlockedWebView(
            surfaceID: validatedID,
            frame: frame,
            schemeHandler: scheme,
            bridgeValidator: validator,
            onExternalLink: onBridgeEvent
        )
        delegate.onDidFinish = { [weak self] wv in
            if let cont = self?.pendingNavigations.removeValue(forKey: ObjectIdentifier(wv)) {
                cont.resume()
            }
        }
        delegate.onDidFail = { [weak self] wv, error in
            if let cont = self?.pendingNavigations.removeValue(forKey: ObjectIdentifier(wv)) {
                cont.resume(throwing: error)
            }
        }
        if let previous = offscreenViews.removeValue(forKey: validatedID) {
            previous.webView.stopLoading()
            if let prior = pendingNavigations.removeValue(forKey: ObjectIdentifier(previous.webView)) {
                prior.resume(throwing: CancellationError())
            }
        }
        offscreenViews[validatedID] = (webView, scheme, delegate)

        try await loadAndWait(webView: webView, url: url)

        let snapCfg = WKSnapshotConfiguration()
        snapCfg.rect = NSRect(x: 0, y: 0, width: widthPx, height: heightPx)
        snapCfg.snapshotWidth = NSNumber(value: widthPx)

        let image: NSImage = try await withCheckedThrowingContinuation { cont in
            webView.takeSnapshot(with: snapCfg) { img, err in
                if let img {
                    cont.resume(returning: img)
                } else {
                    cont.resume(throwing: err ?? NSError(domain: "SteeryWebHost", code: 1))
                }
            }
        }

        guard let tiff = image.tiffRepresentation,
              let rep = NSBitmapImageRep(data: tiff),
              let pngData = rep.representation(using: .png, properties: [:]) else {
            throw NSError(domain: "SteeryWebHost", code: 2)
        }

        let shaHex = SHA256.hash(data: pngData).map { String(format: "%02x", $0) }.joined()
        let roFD = try GuardIpcTransport.makeReadOnlyMemoryFD(pngData)
        let meta = GuardPictureTileMetadata(
            surfaceID: validatedID,
            tileIndex: 0,
            widthPx: widthPx,
            heightPx: heightPx,
            scale: scale,
            byteSize: pngData.count,
            sha256Hex: shaHex,
            mime: "image/png"
        )
        return RenderedSurfaceTile(metadata: meta, readOnlyFD: roFD)
    }

    /// Position-based `onHover` hit-testing (`web.surface_hover`) for unified web charts & Zipper visuals.
    public func queryHover(surfaceID: String, x: Double, y: Double) async -> HoverHitResult {
        guard x.isFinite,
              y.isFinite,
              let validatedID = try? LockdownWebAirlock.validateSurfaceID(surfaceID),
              let entry = offscreenViews[validatedID] else {
            return HoverHitResult(hit: false, label: nil, detail: nil, itemID: nil)
        }
        let script = """
        if (typeof window.__steeryGuardHoverAt === 'function') {
          return JSON.stringify(window.__steeryGuardHoverAt(x, y));
        }
        var el = document.elementFromPoint(x, y);
        if (!el) return JSON.stringify({hit:false});
        var lbl = el.getAttribute('data-hover-label') || el.getAttribute('aria-label') || null;
        var det = el.getAttribute('data-hover-detail') || null;
        var iid = el.getAttribute('data-item-id') || null;
        return JSON.stringify({hit: !!lbl, label: lbl, detail: det, itemID: iid});
        """
        guard let raw = try? await entry.webView.callAsyncJavaScript(
            script,
            arguments: ["x": x, "y": y],
            in: nil,
            contentWorld: .page
        ) as? String,
              let data = raw.data(using: .utf8),
              let decoded = try? JSONDecoder().decode(HoverHitResult.self, from: data) else {
            return HoverHitResult(hit: false, label: nil, detail: nil, itemID: nil)
        }
        return decoded
    }

    /// Evaluates a read-only JS probe on a rendered surface (used by `--self-verify`).
    public func evaluateJSString(surfaceID: String, script: String) async -> String? {
        guard let validatedID = try? LockdownWebAirlock.validateSurfaceID(surfaceID),
              let entry = offscreenViews[validatedID] else {
            return nil
        }
        return try? await entry.webView.evaluateJavaScript(script) as? String
    }

    /// Opens a standalone interactive 120Hz Guard-owned window (`web.window_open`) for Canvas,
    /// PageWindow, AppStandaloneWindow, or click-to-interact visuals.
    public func openStandaloneWindow(
        windowID: String,
        title: String,
        html: String,
        width: CGFloat = 1000,
        height: CGFloat = 760,
        orderFront: Bool = true
    ) throws {
        let validatedID = try LockdownWebAirlock.validateSurfaceID(windowID)
        let url = try LockdownWebAirlock.surfaceURL(surfaceID: validatedID)
        closeStandaloneWindow(windowID: validatedID)

        let scheme = GuardWebSchemeHandler(expectedSurfaceID: validatedID)
        scheme.register(path: "/index.html", data: Data(html.utf8))
        let validator = GuardBridgeMessageValidator(expectedSurfaceID: validatedID, onEvent: onBridgeEvent)
        let rect = NSRect(x: 0, y: 0, width: max(1, width), height: max(1, height))
        let (webView, delegate) = try airlock.makeAirlockedWebView(
            surfaceID: validatedID,
            frame: rect,
            schemeHandler: scheme,
            bridgeValidator: validator,
            onExternalLink: onBridgeEvent
        )
        let win = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        win.isReleasedWhenClosed = false
        win.title = title
        win.contentView = webView
        win.center()
        if orderFront {
            win.makeKeyAndOrderFront(nil)
        }
        standaloneWindows[validatedID] = (win, webView, scheme, delegate)
        webView.load(URLRequest(url: url))
    }

    public func closeStandaloneWindow(windowID: String) {
        let key = (try? LockdownWebAirlock.validateSurfaceID(windowID)) ?? windowID.lowercased()
        if let existing = standaloneWindows.removeValue(forKey: key) {
            existing.window.close()
        }
    }

    private func loadAndWait(webView: WKWebView, url: URL) async throws {
        let key = ObjectIdentifier(webView)
        if let prior = pendingNavigations.removeValue(forKey: key) {
            prior.resume(throwing: CancellationError())
        }
        try await withCheckedThrowingContinuation { cont in
            pendingNavigations[key] = cont
            webView.load(URLRequest(url: url))
        }
    }
}
#endif
