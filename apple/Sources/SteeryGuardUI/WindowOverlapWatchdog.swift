#if os(macOS)
import AppKit
import CoreGraphics
import Foundation

public struct OverlappingWindowHit: Sendable, Equatable {
    public let ownerPID: pid_t
    public let ownerName: String
    public let windowNumber: Int
    public let layer: Int
    public let intersectionWidth: Double
    public let intersectionHeight: Double
}

/// 3-moment overlay tamper detector protecting Guard's Touch ID, Secret Entry, and URL Consent sheets
/// from click-through level-1000 overlay windows drawn by a compromised `SteeryUI` or unknown process.
@MainActor
public final class WindowOverlapWatchdog {
    private static let allowedSystemOwners: Set<String> = [
        "CoreServicesUIAgent",
        "SecurityAgent",
        "LocalAuthenticationUIAgent",
        "AuthenticationServicesAgent",
        "Window Server",
        "Dock",
    ]

    private var timer: Timer?
    private let selfPID: pid_t = getpid()

    public init() {}

    /// Converts an AppKit bottom-left screen rect into CoreGraphics top-left display coordinates.
    public static func cgRect(fromAppKitFrame frame: NSRect) -> CGRect {
        let primaryHeight = NSScreen.screens.first?.frame.height ?? frame.maxY
        return CGRect(
            x: frame.origin.x,
            y: primaryHeight - frame.maxY,
            width: frame.width,
            height: frame.height
        )
    }

    /// Inspects all on-screen windows strictly above `window` via `CGWindowListCopyWindowInfo`.
    /// Returns the first non-Guard, non-Apple-auth window intersecting `window`'s frame, if any.
    public func detectOverlap(above window: NSWindow) -> OverlappingWindowHit? {
        let wid = CGWindowID(window.windowNumber)
        guard wid != kCGNullWindowID else { return nil }
        let targetCG = Self.cgRect(fromAppKitFrame: window.frame)

        let options: CGWindowListOption = [.optionOnScreenAboveWindow, .excludeDesktopElements]
        guard let rawList = CGWindowListCopyWindowInfo(options, wid) as? [[String: Any]] else {
            return nil
        }

        for entry in rawList {
            let ownerPID = (entry[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value ?? 0
            if ownerPID == selfPID { continue }

            let ownerName = (entry[kCGWindowOwnerName as String] as? String) ?? "unknown"
            if Self.allowedSystemOwners.contains(ownerName) { continue }

            let alpha = (entry[kCGWindowAlpha as String] as? NSNumber)?.doubleValue ?? 1.0
            if alpha <= 0.01 { continue }

            guard let boundsDict = entry[kCGWindowBounds as String] as? NSDictionary,
                  let cgBounds = CGRect(dictionaryRepresentation: boundsDict) else {
                continue
            }

            let overlap = targetCG.intersection(cgBounds)
            if !overlap.isNull && overlap.width > 1.0 && overlap.height > 1.0 {
                let num = (entry[kCGWindowNumber as String] as? NSNumber)?.intValue ?? 0
                let layer = (entry[kCGWindowLayer as String] as? NSNumber)?.intValue ?? 0
                return OverlappingWindowHit(
                    ownerPID: ownerPID,
                    ownerName: ownerName,
                    windowNumber: num,
                    layer: layer,
                    intersectionWidth: Double(overlap.width),
                    intersectionHeight: Double(overlap.height)
                )
            }
        }
        return nil
    }

    /// Starts continuous 50 ms polling during biometric wait (Moment 3).
    public func startMonitoring(
        window: NSWindow,
        intervalSeconds: TimeInterval = 0.05,
        onTamper: @escaping @MainActor (OverlappingWindowHit) -> Void
    ) {
        stop()
        let t = Timer.scheduledTimer(withTimeInterval: intervalSeconds, repeats: true) { [weak self, weak window] _ in
            Task { @MainActor in
                guard let self, let window else { return }
                if let hit = self.detectOverlap(above: window) {
                    self.stop()
                    onTamper(hit)
                }
            }
        }
        RunLoop.main.add(t, forMode: .common)
        self.timer = t
    }

    public func stop() {
        timer?.invalidate()
        timer = nil
    }
}
#endif
