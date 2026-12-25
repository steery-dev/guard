#if os(macOS)
import Foundation
import Network
import SteeryGuardBridge
import WebKit

public enum WebAirlockError: Error, Sendable {
    case contentRulesCompileFailed(String)
    case invalidBridgeMessage(String)
}

/// Custom `steery-guard-web://` URL scheme handler serving decrypted payloads strictly from
/// `SteeryWebHost` memory with strict CSP (`connect-src 'none'`).
@MainActor
public final class GuardWebSchemeHandler: NSObject, WKURLSchemeHandler {
    public static let scheme = "steery-guard-web"
    public static let strictCSP =
        "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'none'; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none';"

    private var documents: [String: (mime: String, data: Data)] = [:]

    public override init() {
        super.init()
    }

    public func register(path: String, mime: String = "text/html; charset=utf-8", data: Data) {
        let key = path.hasPrefix("/") ? path : "/\(path)"
        documents[key] = (mime, data)
    }

    public func webView(_ webView: WKWebView, start urlSchemeTask: any WKURLSchemeTask) {
        guard let url = urlSchemeTask.request.url,
              url.scheme?.lowercased() == Self.scheme else {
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
    private let onEvent: @MainActor (GuardWebBridgeEvent) -> Void

    public init(onEvent: @escaping @MainActor (GuardWebBridgeEvent) -> Void) {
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
            guard let h = (dict["height_px"] as? NSNumber)?.doubleValue, dict.count == 3 else {
                throw WebAirlockError.invalidBridgeMessage("invalid measure_height fields")
            }
            return .measureHeight(surfaceID: surfaceID, heightPx: h)
        case "hover_hit":
            guard let x = (dict["x"] as? NSNumber)?.doubleValue,
                  let y = (dict["y"] as? NSNumber)?.doubleValue,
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

    public func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage
    ) {
        if let parsed = try? Self.parseClosedMessage(message.body) {
            onEvent(parsed)
        }
    }
}

/// 5-layer keyless WebKit airlock (`SteeryWebHost.app`, `dev.steery.webhost`):
/// 1. Keyless process isolation (zero Keychain, zero App Group, zero OpenMLS keys)
/// 2. `defaultWebpagePreferences.isLockdownModeEnabled = true` (0 UDP, 0 DNS, WebRTC disabled)
/// 3. 5 separate fail-closed `WKContentRuleList` rules (no regex alternation; refuses WKWebView on failure)
/// 4. Non-persistent data store + strict CSP `connect-src 'none'` on `steery-guard-web://`
/// 5. Non-failover loopback SOCKSv5 blackhole proxy + closed `guardBridge` JS validator
@MainActor
public final class LockdownWebAirlock {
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

    /// Creates a strictly airlocked `WKWebView` backed by all 5 layers.
    public func makeAirlockedWebView(
        frame: NSRect,
        schemeHandler: GuardWebSchemeHandler,
        bridgeValidator: GuardBridgeMessageValidator
    ) -> WKWebView {
        let config = WKWebViewConfiguration()
        let dataStore = WKWebsiteDataStore.nonPersistent()

        if let port = NWEndpoint.Port(rawValue: blackhole.port) {
            var proxy = ProxyConfiguration(socksv5Proxy: .hostPort(host: .ipv4(.loopback), port: port))
            proxy.allowFailover = false
            dataStore.proxyConfigurations = [proxy]
        }
        config.websiteDataStore = dataStore
        config.defaultWebpagePreferences.isLockdownModeEnabled = true
        config.setURLSchemeHandler(schemeHandler, forURLScheme: GuardWebSchemeHandler.scheme)

        let ucc = WKUserContentController()
        ucc.add(contentRuleList)
        ucc.add(bridgeValidator, name: "guardBridge")
        config.userContentController = ucc

        return WKWebView(frame: frame, configuration: config)
    }
}
#endif
