#if os(macOS)
import AppKit
import CoreGraphics
import Darwin
import Foundation

public struct OverlappingWindowHit: Sendable, Equatable {
    public let ownerPID: pid_t
    public let ownerName: String
    public let windowNumber: Int
    public let layer: Int
    public let intersectionWidth: Double
    public let intersectionHeight: Double

    public init(
        ownerPID: pid_t,
        ownerName: String,
        windowNumber: Int,
        layer: Int,
        intersectionWidth: Double,
        intersectionHeight: Double
    ) {
        self.ownerPID = ownerPID
        self.ownerName = ownerName
        self.windowNumber = windowNumber
        self.layer = layer
        self.intersectionWidth = intersectionWidth
        self.intersectionHeight = intersectionHeight
    }
}

/// 3-moment overlay tamper detector protecting Guard's Touch ID, Secret Entry, and URL Consent sheets
/// from click-through level-1000 overlay windows drawn by a compromised `SteeryUI` or unknown process.
@MainActor
public final class WindowOverlapWatchdog {
    /// Immutable SIP/Cryptex-protected macOS system executables permitted to draw above Guard panels.
    /// Verified strictly via kernel `Darwin.proc_pidpath(ownerPID, ...)` rather than spoofable
    /// `kCGWindowOwnerName` strings.
    nonisolated public static let allowedSystemExecutablePaths: Set<String> = [
        "/System/Library/CoreServices/CoreServicesUIAgent.app/Contents/MacOS/CoreServicesUIAgent",
        "/System/Library/Frameworks/Security.framework/Versions/A/MachServices/SecurityAgent.bundle/Contents/MacOS/SecurityAgent",
        "/System/Library/Frameworks/LocalAuthentication.framework/Support/coreautha.bundle/Contents/MacOS/coreautha",
        "/System/Volumes/Preboot/Cryptexes/App/usr/libexec/AuthenticationServicesAgent",
        "/System/Cryptexes/App/usr/libexec/AuthenticationServicesAgent",
        "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer",
        "/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock",
        "/System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter",
    ]

    private var timer: Timer?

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

    /// Resolves the canonical executable path for `pid` via kernel `Darwin.proc_pidpath`.
    /// Fails closed (`nil`) on invalid PIDs (`<= 0`), lookup errors, or boundary truncation.
    nonisolated public static func executablePath(for pid: pid_t) -> String? {
        guard pid > 0 else { return nil }
        var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let len = Darwin.proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count))
        guard len > 0, Int(len) < pathBuf.count else { return nil }
        let path = pathBuf.withUnsafeBufferPointer { ptr in
            ptr.baseAddress.map { String(cString: $0) } ?? ""
        }
        guard path.utf8.count == Int(len) else { return nil }
        return path
    }

    /// Returns `true` only when `pid > 0` resolves via `Darwin.proc_pidpath` to one of the exact
    /// SIP/Cryptex-protected system daemons in `allowedSystemExecutablePaths`.
    /// Spoofed `kCGWindowOwnerName` strings, non-positive PIDs, and lookup errors fail closed.
    nonisolated public static func isVerifiedSystemOwner(
        pid: pid_t,
        resolvePath: (pid_t) -> String? = executablePath(for:)
    ) -> Bool {
        guard pid > 0, let path = resolvePath(pid) else { return false }
        return allowedSystemExecutablePaths.contains(path)
    }

    /// Evaluates a CoreGraphics window list and returns the first visible window overlapping
    /// `targetCGFrame` that is neither the exact target window (`targetWindowNumber`) nor a
    /// SIP/Cryptex-verified macOS system daemon. Never skips other windows owned by the Guard
    /// process itself so self-PID decoy or stacked panels fail closed.
    nonisolated public static func findOverlappingHit(
        in entries: [[String: Any]],
        targetWindowNumber: Int,
        targetCGFrame: CGRect,
        isAllowedSystemOwner: (pid_t) -> Bool = { WindowOverlapWatchdog.isVerifiedSystemOwner(pid: $0) }
    ) -> OverlappingWindowHit? {
        for entry in entries {
            let num = (entry[kCGWindowNumber as String] as? NSNumber)?.intValue ?? 0
            if num == targetWindowNumber { continue }

            let ownerPID = (entry[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value ?? 0
            if isAllowedSystemOwner(ownerPID) { continue }

            let alpha = (entry[kCGWindowAlpha as String] as? NSNumber)?.doubleValue ?? 1.0
            if alpha <= 0.01 { continue }

            guard let boundsDict = entry[kCGWindowBounds as String] as? NSDictionary,
                  let cgBounds = CGRect(dictionaryRepresentation: boundsDict) else {
                continue
            }

            let overlap = targetCGFrame.intersection(cgBounds)
            if !overlap.isNull && overlap.width > 1.0 && overlap.height > 1.0 {
                let ownerName = (entry[kCGWindowOwnerName as String] as? String) ?? "unknown"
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

    /// Inspects all on-screen windows strictly above `window` via `CGWindowListCopyWindowInfo`.
    /// Returns the first non-target, non-Apple-auth window intersecting `window`'s frame, if any.
    public func detectOverlap(above window: NSWindow) -> OverlappingWindowHit? {
        let targetWindowNumber = window.windowNumber
        guard targetWindowNumber > 0 else { return nil }
        let wid = CGWindowID(targetWindowNumber)
        guard wid != kCGNullWindowID else { return nil }
        let targetCG = Self.cgRect(fromAppKitFrame: window.frame)

        let options: CGWindowListOption = [.optionOnScreenAboveWindow, .excludeDesktopElements]
        guard let rawList = CGWindowListCopyWindowInfo(options, wid) as? [[String: Any]] else {
            return nil
        }

        return Self.findOverlappingHit(
            in: rawList,
            targetWindowNumber: targetWindowNumber,
            targetCGFrame: targetCG
        )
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
