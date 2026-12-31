#if os(macOS)
import Foundation
import Network
import ObjectiveC
import SteeryGuardBridge
import WebKit

public enum WebAirlockError: Error, Sendable, Equatable {
    case contentRulesCompileFailed(String)
    case invalidBridgeMessage(String)
    case invalidSurfaceID(String)
    case invalidBlackholePort(UInt16)
}

/// Custom `steery-guard-web://` URL scheme handler serving decrypted payloads strictly from
/// `SteeryWebHost` memory with strict CSP (`connect-src 'none'`).
@MainActor
public final class GuardWebSchemeHandler: NSObject, WKURLSchemeHandler {
    public static let scheme = "steery-guard-web"
    public static let strictCSP =
        "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'none'; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none';"

    private let expectedSurfaceID: String?
    private var documents: [String: (mime: String, data: Data)] = [:]

    public init(expectedSurfaceID: String? = nil) {
        self.expectedSurfaceID = expectedSurfaceID?.lowercased()
        super.init()
    }

    public func register(path: String, mime: String = "text/html; charset=utf-8", data: Data) {
        let key = path.hasPrefix("/") ? path : "/\(path)"
        documents[key] = (mime, data)
    }

    public func webView(_ webView: WKWebView, start urlSchemeTask: any WKURLSchemeTask) {
        guard let url = urlSchemeTask.request.url,
              url.scheme?.lowercased() == Self.scheme,
              url.user == nil,
              url.password == nil,
              url.port == nil else {
            urlSchemeTask.didFailWithError(URLError(.unsupportedURL))
            return
        }
        if let expectedSurfaceID,
           url.host?.lowercased() != expectedSurfaceID {
            urlSchemeTask.didFailWithError(URLError(.unsupportedURL))
            return
        }
        let path = url.path.isEmpty ? "/index.html" : url.path
        guard let entry = documents[path] else {
            urlSchemeTask.didFailWithError(URLError(.fileDoesNotExist))
            return
        }
        let headers: [String: String] = [
            "Content-Type": entry.mime,
            "Content-Length": "\(entry.data.count)",
            "Content-Security-Policy": Self.strictCSP,
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        ]
        guard let resp = HTTPURLResponse(
            url: url,
            statusCode: 200,
            httpVersion: "HTTP/1.1",
            headerFields: headers
        ) else {
            urlSchemeTask.didFailWithError(URLError(.cannotDecodeRawData))
            return
        }
        urlSchemeTask.didReceive(resp)
        urlSchemeTask.didReceive(entry.data)
        urlSchemeTask.didFinish()
    }

    public func webView(_ webView: WKWebView, stop urlSchemeTask: any WKURLSchemeTask) {}
}

/// Validates every JS→Guard `window.webkit.messageHandlers.guardBridge.postMessage(...)` frame
/// against the closed `GuardWebBridgeEvent` schema (`specs/PUBLIC_GUARD.md` §4.2).
@MainActor
public final class GuardBridgeMessageValidator: NSObject, WKScriptMessageHandler {
    private let expectedSurfaceID: String?
    private let onEvent: @MainActor (GuardWebBridgeEvent) -> Void

    public init(
        expectedSurfaceID: String? = nil,
        onEvent: @escaping @MainActor (GuardWebBridgeEvent) -> Void
    ) {
        self.expectedSurfaceID = expectedSurfaceID?.lowercased()
        self.onEvent = onEvent
    }

    public static func parseClosedMessage(_ rawBody: Any) throws -> GuardWebBridgeEvent {
        guard let dict = rawBody as? [String: Any],
              let kind = dict["kind"] as? String,
              let surfaceID = dict["surface_id"] as? String else {
            throw WebAirlockError.invalidBridgeMessage("missing kind or surface_id")
        }
        switch kind {
        case "measure_height":
            guard let h = (dict["height_px"] as? NSNumber)?.doubleValue, h.isFinite, dict.count == 3 else {
                throw WebAirlockError.invalidBridgeMessage("invalid measure_height fields")
            }
            return .measureHeight(surfaceID: surfaceID, heightPx: h)
        case "hover_hit":
            guard let x = (dict["x"] as? NSNumber)?.doubleValue,
                  let y = (dict["y"] as? NSNumber)?.doubleValue,
                  x.isFinite,
                  y.isFinite,
                  let label = dict["label"] as? String else {
                throw WebAirlockError.invalidBridgeMessage("invalid hover_hit fields")
            }
            let detail = dict["detail"] as? String
            let expectedMax = detail == nil ? 5 : 6
            guard dict.count <= expectedMax else {
                throw WebAirlockError.invalidBridgeMessage("unexpected keys in hover_hit")
            }
            return .hoverHit(surfaceID: surfaceID, x: x, y: y, label: label, detail: detail)
        case "select_explain":
            guard let itemID = dict["item_id"] as? String, dict.count == 3 else {
                throw WebAirlockError.invalidBridgeMessage("invalid select_explain fields")
            }
            return .selectExplain(surfaceID: surfaceID, itemID: itemID)
        case "zipper_depth":
            guard let depth = (dict["depth"] as? NSNumber)?.intValue, dict.count == 3 else {
                throw WebAirlockError.invalidBridgeMessage("invalid zipper_depth fields")
            }
            return .zipperDepth(surfaceID: surfaceID, depth: depth)
        case "form_value":
            guard let field = dict["field"] as? String,
                  let val = dict["value"] as? String,
                  dict.count == 4 else {
                throw WebAirlockError.invalidBridgeMessage("invalid form_value fields")
            }
            return .formValue(surfaceID: surfaceID, field: field, value: val)
        case "session_ask":
            guard let prompt = dict["prompt"] as? String, dict.count == 3 else {
                throw WebAirlockError.invalidBridgeMessage("invalid session_ask fields")
            }
            return .sessionAsk(surfaceID: surfaceID, prompt: prompt)
        case "open_link":
            guard let url = dict["url"] as? String, dict.count == 3 else {
                throw WebAirlockError.invalidBridgeMessage("invalid open_link fields")
            }
            return .openLink(surfaceID: surfaceID, url: url)
        default:
            throw WebAirlockError.invalidBridgeMessage("unknown guardBridge kind: \(kind)")
        }
    }

    private static func surfaceID(of event: GuardWebBridgeEvent) -> String {
        switch event {
        case .measureHeight(let sid, _),
             .hoverHit(let sid, _, _, _, _),
             .selectExplain(let sid, _),
             .zipperDepth(let sid, _),
             .formValue(let sid, _, _),
             .sessionAsk(let sid, _),
             .openLink(let sid, _):
            return sid
        }
    }

    /// Fail-closed frame origin check for `WKScriptMessage` deliveries: requires the main frame,
    /// clean `steery-guard-web://<surfaceID>/...` authority, matching `expectedSurfaceID` (when set),
    /// and a message `surface_id` matching the sender frame host.
    public static func isAllowedMessageOrigin(
        isMainFrame: Bool,
        frameURL: URL?,
        expectedSurfaceID: String?,
        messageSurfaceID: String
    ) -> Bool {
        guard isMainFrame,
              let url = frameURL,
              let scheme = url.scheme?.lowercased(),
              scheme == GuardWebSchemeHandler.scheme,
              url.user == nil,
              url.password == nil,
              url.port == nil,
              let rawHost = url.host,
              let frameHost = try? LockdownWebAirlock.validateSurfaceID(rawHost) else {
            return false
        }
        if let expectedSurfaceID, frameHost != expectedSurfaceID.lowercased() {
            return false
        }
        return messageSurfaceID.lowercased() == frameHost
    }

    public func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage
    ) {
        guard message.frameInfo.isMainFrame,
              let parsed = try? Self.parseClosedMessage(message.body) else {
            return
        }
        let msgSurfaceID = Self.surfaceID(of: parsed)
        guard Self.isAllowedMessageOrigin(
            isMainFrame: message.frameInfo.isMainFrame,
            frameURL: message.frameInfo.request.url,
            expectedSurfaceID: expectedSurfaceID,
            messageSurfaceID: msgSurfaceID
        ) else {
            return
        }
        onEvent(parsed)
    }
}

/// Fail-closed `WKNavigationDelegate` + `WKUIDelegate` installed directly by `LockdownWebAirlock`.
/// Permits ONLY `steery-guard-web://<validated-surfaceID>/...` navigations inside the current frame;
/// blocks every other scheme (`file:`, `ssh:`, `mailto:`, `steery:`, `x-apple.systempreferences:`,
/// `http:`, `https:`, `data:`, `blob:`, `about:`, `javascript:`, etc.) and every `window.open` /
/// popup / native file panel / JS modal dialog, routing user-clicked external links solely through
/// `guardBridge` (`GuardWebBridgeEvent.openLink`) for `GuardURLConsentSheet` evaluation.
@MainActor
public final class GuardAirlockNavigationDelegate: NSObject, WKNavigationDelegate, WKUIDelegate {
    public let allowedSurfaceID: String
    public private(set) var blockedNavigationCount: Int = 0
    public private(set) var blockedPopupCount: Int = 0
    public private(set) var lastBlockedURL: String?

    public var onDidFinish: (@MainActor (WKWebView) -> Void)?
    public var onDidFail: (@MainActor (WKWebView, any Error) -> Void)?
    private let onExternalLink: (@MainActor (GuardWebBridgeEvent) -> Void)?

    public init(
        allowedSurfaceID: String,
        onExternalLink: (@MainActor (GuardWebBridgeEvent) -> Void)? = nil
    ) {
        self.allowedSurfaceID = allowedSurfaceID.lowercased()
        self.onExternalLink = onExternalLink
        super.init()
    }

    /// Returns `true` strictly for `steery-guard-web://<allowedSurfaceID>/...` with clean authority.
    public func isAllowedAirlockURL(_ url: URL?) -> Bool {
        guard let url,
              let scheme = url.scheme?.lowercased(),
              scheme == GuardWebSchemeHandler.scheme,
              let host = url.host?.lowercased(),
              host == allowedSurfaceID,
              url.user == nil,
              url.password == nil,
              url.port == nil else {
            return false
        }
        return true
    }

    public func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping @MainActor @Sendable (WKNavigationActionPolicy) -> Void
    ) {
        let url = navigationAction.request.url
        if navigationAction.targetFrame != nil, isAllowedAirlockURL(url) {
            decisionHandler(.allow)
            return
        }
        blockedNavigationCount += 1
        lastBlockedURL = url?.absoluteString ?? "<nil>"
        if navigationAction.navigationType == .linkActivated, let externalURL = url {
            onExternalLink?(.openLink(surfaceID: allowedSurfaceID, url: externalURL.absoluteString))
        }
        decisionHandler(.cancel)
    }

    public func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationResponse: WKNavigationResponse,
        decisionHandler: @escaping @MainActor @Sendable (WKNavigationResponsePolicy) -> Void
    ) {
        guard navigationResponse.canShowMIMEType,
              isAllowedAirlockURL(navigationResponse.response.url) else {
            blockedNavigationCount += 1
            lastBlockedURL = navigationResponse.response.url?.absoluteString ?? "<nil>"
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    public func webView(
        _ webView: WKWebView,
        createWebViewWith configuration: WKWebViewConfiguration,
        for navigationAction: WKNavigationAction,
        windowFeatures: WKWindowFeatures
    ) -> WKWebView? {
        blockedPopupCount += 1
        let url = navigationAction.request.url
        lastBlockedURL = url?.absoluteString ?? "<nil>"
        if navigationAction.navigationType == .linkActivated, let externalURL = url {
            onExternalLink?(.openLink(surfaceID: allowedSurfaceID, url: externalURL.absoluteString))
        }
        return nil
    }

    public func webView(
        _ webView: WKWebView,
        runJavaScriptAlertPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping @MainActor @Sendable () -> Void
    ) {
        completionHandler()
    }

    public func webView(
        _ webView: WKWebView,
        runJavaScriptConfirmPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping @MainActor @Sendable (Bool) -> Void
    ) {
        completionHandler(false)
    }

    public func webView(
        _ webView: WKWebView,
        runJavaScriptTextInputPanelWithPrompt prompt: String,
        defaultText: String?,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping @MainActor @Sendable (String?) -> Void
    ) {
        completionHandler(nil)
    }

    public func webView(
        _ webView: WKWebView,
        runOpenPanelWith parameters: WKOpenPanelParameters,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping @MainActor @Sendable ([URL]?) -> Void
    ) {
        completionHandler(nil)
    }

    public func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        onDidFinish?(webView)
    }

    public func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: any Error) {
        onDidFail?(webView, error)
    }

    public func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: any Error) {
        onDidFail?(webView, error)
    }
}

/// 5-layer keyless WebKit airlock (`SteeryWebHost.app`, `dev.steery.webhost`):
/// 1. Keyless process isolation (zero Keychain, zero App Group, zero OpenMLS keys)
/// 2. `defaultWebpagePreferences.isLockdownModeEnabled = true` (0 UDP, 0 DNS, WebRTC disabled)
/// 3. 5 separate fail-closed `WKContentRuleList` rules (no regex alternation; refuses WKWebView on failure)
///    + fail-closed `WKNavigationDelegate` & `WKUIDelegate` pinning `steery-guard-web://<surfaceID>`
/// 4. Non-persistent data store + strict CSP `connect-src 'none'` on `steery-guard-web://`
/// 5. Non-failover loopback SOCKSv5 blackhole proxy + closed `guardBridge` JS validator
@MainActor
public final class LockdownWebAirlock {
    private static var airlockDelegateAssocKey: UInt8 = 0

    /// Five separate rules (macOS WebKit rejects `(https?|wss?|ftp)` regex alternation).
    public static let fiveBlockRulesJSON = """
    [
      {"trigger":{"url-filter":"^http://.*"},"action":{"type":"block"}},
      {"trigger":{"url-filter":"^https://.*"},"action":{"type":"block"}},
      {"trigger":{"url-filter":"^ws://.*"},"action":{"type":"block"}},
      {"trigger":{"url-filter":"^wss://.*"},"action":{"type":"block"}},
      {"trigger":{"url-filter":"^ftp://.*"},"action":{"type":"block"}}
    ]
    """

    public let blackhole: SOCKS5BlackholeServer
    public let contentRuleList: WKContentRuleList

    private init(blackhole: SOCKS5BlackholeServer, contentRuleList: WKContentRuleList) {
        self.blackhole = blackhole
        self.contentRuleList = contentRuleList
    }

    /// Validates a `surfaceID` / `windowID` as a strict single DNS-safe host label (`[a-z0-9][a-z0-9-]{0,62}`,
    /// ending with alphanumeric) to prevent URL authority injection or force-unwrap crashes.
    public static func validateSurfaceID(_ raw: String) throws -> String {
        let lower = raw.lowercased()
        let bytes = Array(lower.utf8)
        guard !bytes.isEmpty, bytes.count <= 63 else {
            throw WebAirlockError.invalidSurfaceID("surfaceID length must be 1...63")
        }
        func isAlnum(_ b: UInt8) -> Bool {
            (b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x7A)
        }
        guard let first = bytes.first, let last = bytes.last,
              isAlnum(first), isAlnum(last),
              bytes.allSatisfy({ isAlnum($0) || $0 == 0x2D }) else {
            throw WebAirlockError.invalidSurfaceID("surfaceID contains disallowed URL authority characters")
        }
        return lower
    }

    /// Builds a validated `steery-guard-web://<surfaceID><path>` URL without force-unwrapping.
    public static func surfaceURL(surfaceID: String, path: String = "/index.html") throws -> URL {
        let validated = try validateSurfaceID(surfaceID)
        guard path.hasPrefix("/"),
              !path.contains(".."),
              !path.contains("\\"),
              path.unicodeScalars.allSatisfy({ $0.value >= 0x21 && $0.value <= 0x7E }) else {
            throw WebAirlockError.invalidSurfaceID("invalid surface path")
        }
        var comps = URLComponents()
        comps.scheme = GuardWebSchemeHandler.scheme
        comps.host = validated
        comps.path = path
        guard let url = comps.url,
              url.scheme?.lowercased() == GuardWebSchemeHandler.scheme,
              url.host?.lowercased() == validated,
              url.user == nil,
              url.password == nil,
              url.port == nil else {
            throw WebAirlockError.invalidSurfaceID("failed to construct validated surface URL")
        }
        return url
    }

    /// Compiles the 5 separate block rules and starts the loopback SOCKSv5 blackhole.
    /// Fails closed (throws) if rule compilation fails — NEVER creates an unprotected `WKWebView`.
    public static func createFailClosed(
        onLeakAttempt: @escaping @Sendable () -> Void = {}
    ) async throws -> LockdownWebAirlock {
        let blackhole = try SOCKS5BlackholeServer(onLeakAttempt: onLeakAttempt)
        let ruleList: WKContentRuleList = try await withCheckedThrowingContinuation { cont in
            WKContentRuleListStore.default().compileContentRuleList(
                forIdentifier: "dev.steery.webhost.block-all-net-v2",
                encodedContentRuleList: fiveBlockRulesJSON
            ) { list, error in
                if let list {
                    cont.resume(returning: list)
                } else {
                    cont.resume(
                        throwing: WebAirlockError.contentRulesCompileFailed(
                            error?.localizedDescription ?? "unknown WKContentRuleList compile failure"
                        )
                    )
                }
            }
        }
        return LockdownWebAirlock(blackhole: blackhole, contentRuleList: ruleList)
    }

    /// Builds the fail-closed non-failover loopback SOCKSv5 blackhole `ProxyConfiguration`.
    /// Throws `WebAirlockError.invalidBlackholePort` when `rawPort` cannot form a valid `NWEndpoint.Port`.
    public static func makeBlackholeProxyConfiguration(port rawPort: UInt16) throws -> ProxyConfiguration {
        guard rawPort != 0, let port = NWEndpoint.Port(rawValue: rawPort) else {
            throw WebAirlockError.invalidBlackholePort(rawPort)
        }
        var proxy = ProxyConfiguration(socksv5Proxy: .hostPort(host: .ipv4(.loopback), port: port))
        proxy.allowFailover = false
        return proxy
    }

    /// Creates a strictly airlocked `WKWebView` backed by all 5 layers plus a retained fail-closed
    /// `WKNavigationDelegate` and `WKUIDelegate` pinned strictly to `steery-guard-web://<surfaceID>/...`.
    public func makeAirlockedWebView(
        surfaceID: String,
        frame: NSRect,
        schemeHandler: GuardWebSchemeHandler,
        bridgeValidator: GuardBridgeMessageValidator,
        onExternalLink: (@MainActor (GuardWebBridgeEvent) -> Void)? = nil
    ) throws -> (webView: WKWebView, delegate: GuardAirlockNavigationDelegate) {
        let validatedID = try Self.validateSurfaceID(surfaceID)
        let config = WKWebViewConfiguration()
        let dataStore = WKWebsiteDataStore.nonPersistent()

        let proxy = try Self.makeBlackholeProxyConfiguration(port: blackhole.port)
        dataStore.proxyConfigurations = [proxy]
        config.websiteDataStore = dataStore
        config.defaultWebpagePreferences.isLockdownModeEnabled = true
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        config.setURLSchemeHandler(schemeHandler, forURLScheme: GuardWebSchemeHandler.scheme)

        let ucc = WKUserContentController()
        ucc.add(contentRuleList)
        ucc.add(bridgeValidator, name: "guardBridge")
        config.userContentController = ucc

        let webView = WKWebView(frame: frame, configuration: config)
        webView.allowsLinkPreview = false
        let delegate = GuardAirlockNavigationDelegate(
            allowedSurfaceID: validatedID,
            onExternalLink: onExternalLink
        )
        webView.navigationDelegate = delegate
        webView.uiDelegate = delegate
        objc_setAssociatedObject(
            webView,
            &Self.airlockDelegateAssocKey,
            delegate,
            .OBJC_ASSOCIATION_RETAIN_NONATOMIC
        )
        return (webView, delegate)
    }
}
#endif
