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

            let badRejected: Bool
            do {
                _ = try GuardBridgeMessageValidator.parseClosedMessage(["kind": "eval_shell", "surface_id": "x"])
                badRejected = false
            } catch {
                badRejected = true
            }

            let hits = airlock.blackhole.hitCount
            let rtcOK = rtcType == "undefined"
            let allOK = rtcOK && hits == 0 && pngMagic && writeDenied && hover.label == "Revenue Q4" && badRejected

            let report = WebHostSelfVerifyReport(
                contentRulesCompiled: true,
                lockdownRtcUndefined: rtcOK,
                blackholeHits: hits,
                tilePngRendered: pngMagic,
                tileByteSize: bytes.count,
                tileReadOnlyFDWriteDenied: writeDenied,
                hoverHitLabel: hover.label,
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
