#if os(macOS)
import AppKit
import Darwin
import Foundation
import SteeryGuardBridge
import SteeryWebHost

struct WebHostSelfVerifyReport: Codable {
    var contentRulesCompiled: Bool
    var lockdownRtcUndefined: Bool
    var blackholeHits: Int
    var tilePngRendered: Bool
    var tileByteSize: Int
    var tileReadOnlyFDWriteDenied: Bool
    var hoverHitLabel: String?
    var hoverNonFiniteRejected: Bool
    var invalidSurfaceIDsRejected: Bool
    var nonAirlockSchemesBlocked: Bool
    var blockedNavigationCount: Int
    var standaloneWindowHasDelegates: Bool
    var closedBridgeRejectsUnknown: Bool
    var verdict: String
}

@MainActor
final class WebHostSelfVerifyDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        Task { @MainActor in
            await self.runVerification()
        }
    }

    func runVerification() async {
        do {
            let airlock = try await LockdownWebAirlock.createFailClosed()
            let surface = UnifiedPictureTileSurface(airlock: airlock)

            let html = """
            <!doctype html>
            <html>
            <body style="margin:0;background:#0d1117;color:#e6edf3;font-family:-apple-system;">
              <div id="bar" data-hover-label="Revenue Q4" data-hover-detail="$420k" data-item-id="bar-q4"
                   style="position:absolute;left:20px;top:20px;width:200px;height:80px;background:#2f81f7;">
                Unified Chart Tile
              </div>
              <script>
                window.__rtcType = typeof RTCPeerConnection;
                try { fetch('https://1.1.1.1/leak').catch(function(){}); } catch(e) {}
                try { new WebSocket('wss://1.1.1.1/leak'); } catch(e) {}
              </script>
            </body>
            </html>
            """

            let tile = try await surface.renderTileToReadOnlyFD(
                surfaceID: "verify-chart-1",
                html: html,
                widthPx: 320,
                heightPx: 140
            )
            let writeDenied = "x".withCString { Darwin.write(tile.readOnlyFD, $0, 1) } < 0
            let bytes = try GuardIpcTransport.readAllAndClose(fd: tile.readOnlyFD)
            let pngMagic = bytes.count >= 8 && bytes.prefix(4) == Data([0x89, 0x50, 0x4E, 0x47])

            let rtcType = await surface.evaluateJSString(surfaceID: "verify-chart-1", script: "window.__rtcType")
            let hover = await surface.queryHover(surfaceID: "verify-chart-1", x: 60, y: 50)
            let hoverNaN = await surface.queryHover(surfaceID: "verify-chart-1", x: .nan, y: 50)
            let hoverInf = await surface.queryHover(surfaceID: "verify-chart-1", x: 60, y: .infinity)
            let hoverNonFiniteRejected = !hoverNaN.hit && !hoverInf.hit

            // Verify invalid surfaceIDs / windowIDs are rejected (no URL authority injection or force-unwrap).
            let badIDs = ["", "../evil", "a@b", "foo/bar", "bad:80", "-leading", "trailing-"]
            var invalidSurfaceIDsRejected = true
            for badID in badIDs {
                if (try? LockdownWebAirlock.validateSurfaceID(badID)) != nil {
                    invalidSurfaceIDsRejected = false
                }
                if (try? surface.openStandaloneWindow(windowID: badID, title: "Bad", html: html, orderFront: false)) != nil {
                    invalidSurfaceIDsRejected = false
                }
            }

            // Verify live navigation blocking of non-airlock schemes on offscreen WebView.
            let escapeTargets = [
                "file:///etc/passwd",
                "ssh://attacker@example.com",
                "mailto:leak@example.com",
                "steery://open/evil",
                "x-apple.systempreferences:com.apple.preference.security",
                "steery-guard-web://other-surface/index.html",
            ]
            for target in escapeTargets {
                _ = await surface.evaluateJSString(
                    surfaceID: "verify-chart-1",
                    script: "window.location.href = '\(target)'; 'triggered';"
                )
                try? await Task.sleep(for: .milliseconds(30))
            }
            _ = await surface.evaluateJSString(
                surfaceID: "verify-chart-1",
                script: "window.open('steery://open/popup', '_blank'); 'popup';"
            )
            try? await Task.sleep(for: .milliseconds(40))

            let offscreenDelegate = surface.offscreenAirlockDelegate(surfaceID: "verify-chart-1")
            let currentHref = await surface.evaluateJSString(surfaceID: "verify-chart-1", script: "window.location.href")
            let delegateBlocksAllEscapeSchemes = offscreenDelegate.map { del in
                escapeTargets.allSatisfy { !del.isAllowedAirlockURL(URL(string: $0)) }
                    && del.isAllowedAirlockURL(URL(string: "steery-guard-web://verify-chart-1/index.html"))
            } ?? false
            let blockedNavCount = offscreenDelegate?.blockedNavigationCount ?? 0
            let nonAirlockSchemesBlocked = delegateBlocksAllEscapeSchemes
                && surface.offscreenHasAirlockDelegates(surfaceID: "verify-chart-1")
                && blockedNavCount >= 1
                && currentHref == "steery-guard-web://verify-chart-1/index.html"

            // Verify standalone window also installs and retains fail-closed WKNavigationDelegate + WKUIDelegate.
            try surface.openStandaloneWindow(
                windowID: "verify-standalone-1",
                title: "Verify Standalone",
                html: html,
                width: 320,
                height: 200,
                orderFront: false
            )
            let standaloneDelegate = surface.standaloneAirlockDelegate(windowID: "verify-standalone-1")
            let standaloneWindowHasDelegates = standaloneDelegate != nil
                && surface.standaloneHasAirlockDelegates(windowID: "verify-standalone-1")
                && (standaloneDelegate?.isAllowedAirlockURL(URL(string: "steery-guard-web://verify-standalone-1/index.html")) == true)
                && (standaloneDelegate?.isAllowedAirlockURL(URL(string: "file:///etc/passwd")) == false)
                && (standaloneDelegate?.isAllowedAirlockURL(URL(string: "steery://open/evil")) == false)
            surface.closeStandaloneWindow(windowID: "verify-standalone-1")

            let badRejected: Bool
            do {
                _ = try GuardBridgeMessageValidator.parseClosedMessage(["kind": "eval_shell", "surface_id": "x"])
                badRejected = false
            } catch {
                badRejected = true
            }
            let originEnforced = GuardBridgeMessageValidator.isAllowedMessageOrigin(
                isMainFrame: true,
                frameURL: URL(string: "steery-guard-web://verify-chart-1/index.html"),
                expectedSurfaceID: "verify-chart-1",
                messageSurfaceID: "verify-chart-1"
            ) && !GuardBridgeMessageValidator.isAllowedMessageOrigin(
                isMainFrame: false,
                frameURL: URL(string: "steery-guard-web://verify-chart-1/index.html"),
                expectedSurfaceID: "verify-chart-1",
                messageSurfaceID: "verify-chart-1"
            ) && !GuardBridgeMessageValidator.isAllowedMessageOrigin(
                isMainFrame: true,
                frameURL: URL(string: "https://evil.example/index.html"),
                expectedSurfaceID: "verify-chart-1",
                messageSurfaceID: "verify-chart-1"
            ) && !GuardBridgeMessageValidator.isAllowedMessageOrigin(
                isMainFrame: true,
                frameURL: URL(string: "steery-guard-web://other-surface/index.html"),
                expectedSurfaceID: "verify-chart-1",
                messageSurfaceID: "verify-chart-1"
            )

            let hits = airlock.blackhole.hitCount
            let rtcOK = rtcType == "undefined"
            let allOK = rtcOK && hits == 0 && pngMagic && writeDenied && hover.label == "Revenue Q4"
                && hoverNonFiniteRejected && invalidSurfaceIDsRejected
                && nonAirlockSchemesBlocked && standaloneWindowHasDelegates && badRejected && originEnforced

            let report = WebHostSelfVerifyReport(
                contentRulesCompiled: true,
                lockdownRtcUndefined: rtcOK,
                blackholeHits: hits,
                tilePngRendered: pngMagic,
                tileByteSize: bytes.count,
                tileReadOnlyFDWriteDenied: writeDenied,
                hoverHitLabel: hover.label,
                hoverNonFiniteRejected: hoverNonFiniteRejected,
                invalidSurfaceIDsRejected: invalidSurfaceIDsRejected,
                nonAirlockSchemesBlocked: nonAirlockSchemesBlocked,
                blockedNavigationCount: blockedNavCount,
                standaloneWindowHasDelegates: standaloneWindowHasDelegates,
                closedBridgeRejectsUnknown: badRejected,
                verdict: allOK ? "VERIFIED" : "FAILED"
            )
            let enc = JSONEncoder()
            enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            if let data = try? enc.encode(report), let text = String(data: data, encoding: .utf8) {
                print(text)
            }
            airlock.blackhole.stop()
            exit(allOK ? 0 : 1)
        } catch {
            fputs("SteeryWebHost self-verify failed: \(error)\n", stderr)
            exit(1)
        }
    }
}

@main
struct SteeryWebHostMain {
    static func main() {
        MainActor.assumeIsolated {
            let app = NSApplication.shared
            app.setActivationPolicy(.accessory)
            let delegate = WebHostSelfVerifyDelegate()
            app.delegate = delegate
            app.run()
        }
    }
}
#endif
