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
public final class UnifiedPictureTileSurface: NSObject, WKNavigationDelegate {
    private let airlock: LockdownWebAirlock
    private let onBridgeEvent: @MainActor (GuardWebBridgeEvent) -> Void

    private var offscreenViews: [String: (webView: WKWebView, scheme: GuardWebSchemeHandler)] = [:]
    private var standaloneWindows: [String: (window: NSWindow, webView: WKWebView, scheme: GuardWebSchemeHandler)] = [:]
    private var pendingNavigations: [ObjectIdentifier: CheckedContinuation<Void, Error>] = [:]

    public init(
        airlock: LockdownWebAirlock,
        onBridgeEvent: @escaping @MainActor (GuardWebBridgeEvent) -> Void = { _ in }
    ) {
        self.airlock = airlock
        self.onBridgeEvent = onBridgeEvent
        super.init()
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
        let scheme = GuardWebSchemeHandler()
        scheme.register(path: "/index.html", data: Data(html.utf8))
        let validator = GuardBridgeMessageValidator(onEvent: onBridgeEvent)
        let frame = NSRect(x: 0, y: 0, width: max(1, widthPx), height: max(1, heightPx))
        let webView = airlock.makeAirlockedWebView(
            frame: frame,
            schemeHandler: scheme,
            bridgeValidator: validator
        )
        webView.navigationDelegate = self
        offscreenViews[surfaceID] = (webView, scheme)

        let url = URL(string: "\(GuardWebSchemeHandler.scheme)://\(surfaceID)/index.html")!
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
            surfaceID: surfaceID,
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
        guard let entry = offscreenViews[surfaceID] else {
            return HoverHitResult(hit: false, label: nil, detail: nil, itemID: nil)
        }
        let js = """
        (function(){
          if (typeof window.__steeryGuardHoverAt === 'function') {
            return JSON.stringify(window.__steeryGuardHoverAt(\(x), \(y)));
          }
          var el = document.elementFromPoint(\(x), \(y));
          if (!el) return JSON.stringify({hit:false});
          var lbl = el.getAttribute('data-hover-label') || el.getAttribute('aria-label') || null;
          var det = el.getAttribute('data-hover-detail') || null;
          var iid = el.getAttribute('data-item-id') || null;
          return JSON.stringify({hit: !!lbl, label: lbl, detail: det, itemID: iid});
        })();
        """
        guard let raw = try? await entry.webView.evaluateJavaScript(js) as? String,
              let data = raw.data(using: .utf8),
              let decoded = try? JSONDecoder().decode(HoverHitResult.self, from: data) else {
            return HoverHitResult(hit: false, label: nil, detail: nil, itemID: nil)
        }
        return decoded
    }

    /// Evaluates a read-only JS probe on a rendered surface (used by `--self-verify`).
    public func evaluateJSString(surfaceID: String, script: String) async -> String? {
        guard let entry = offscreenViews[surfaceID] else { return nil }
        return try? await entry.webView.evaluateJavaScript(script) as? String
    }

    /// Opens a standalone interactive 120Hz Guard-owned window (`web.window_open`) for Canvas,
    /// PageWindow, AppStandaloneWindow, or click-to-interact visuals.
    public func openStandaloneWindow(
        windowID: String,
        title: String,
        html: String,
        width: CGFloat = 1000,
        height: CGFloat = 760
    ) {
        closeStandaloneWindow(windowID: windowID)
        let scheme = GuardWebSchemeHandler()
        scheme.register(path: "/index.html", data: Data(html.utf8))
        let validator = GuardBridgeMessageValidator(onEvent: onBridgeEvent)
        let rect = NSRect(x: 0, y: 0, width: width, height: height)
        let webView = airlock.makeAirlockedWebView(
            frame: rect,
            schemeHandler: scheme,
            bridgeValidator: validator
        )
        let win = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        win.title = title
        win.contentView = webView
        win.center()
        win.makeKeyAndOrderFront(nil)
        standaloneWindows[windowID] = (win, webView, scheme)
        if let url = URL(string: "\(GuardWebSchemeHandler.scheme)://\(windowID)/index.html") {
            webView.load(URLRequest(url: url))
        }
    }

    public func closeStandaloneWindow(windowID: String) {
        if let existing = standaloneWindows.removeValue(forKey: windowID) {
            existing.window.close()
        }
    }

    private func loadAndWait(webView: WKWebView, url: URL) async throws {
        try await withCheckedThrowingContinuation { cont in
            pendingNavigations[ObjectIdentifier(webView)] = cont
            webView.load(URLRequest(url: url))
        }
    }

    public func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        if let cont = pendingNavigations.removeValue(forKey: ObjectIdentifier(webView)) {
            cont.resume()
        }
    }

    public func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: any Error) {
        if let cont = pendingNavigations.removeValue(forKey: ObjectIdentifier(webView)) {
            cont.resume(throwing: error)
        }
    }

    public func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: any Error) {
        if let cont = pendingNavigations.removeValue(forKey: ObjectIdentifier(webView)) {
            cont.resume(throwing: error)
        }
    }
}
#endif
