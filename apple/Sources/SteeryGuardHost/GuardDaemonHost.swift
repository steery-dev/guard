#if os(macOS)
import AppKit
import Darwin
import Foundation
import SteeryGuardBridge
import SteeryGuardUI

/// Captures host localization & timezone defaults BEFORE Seatbelt locks `SteeryUI`
/// so clocks, date formats, and language settings never reset to GMT / US AM-PM.
public struct GuardHostLocaleSnapshot: Sendable, Equatable {
    public let tz: String
    public let lang: String
    public let appleLocale: String
    public let appleLanguages: [String]
    public let theme: String

    public static func captureCurrent() -> GuardHostLocaleSnapshot {
        let env = ProcessInfo.processInfo.environment
        let tz = env["TZ"] ?? TimeZone.current.identifier
        let lang = env["LANG"] ?? "en_US.UTF-8"
        let locale = (UserDefaults.standard.string(forKey: "AppleLocale")) ?? Locale.current.identifier
        let langs = (UserDefaults.standard.stringArray(forKey: "AppleLanguages")) ?? Locale.preferredLanguages
        let isDark = UserDefaults.standard.string(forKey: "AppleInterfaceStyle") == "Dark"
        return GuardHostLocaleSnapshot(
            tz: tz,
            lang: lang,
            appleLocale: locale,
            appleLanguages: langs.isEmpty ? ["en"] : langs,
            theme: isDark ? "dark" : "light"
        )
    }
}

/// Spawns helper processes (`SteeryWebHost.app`, or `SteeryGuard.app` fallback) with
/// `responsibility_spawnattrs_setdisclaim` so macOS TCC permissions NEVER land on closed `SteeryUI`.
public enum GuardDisclaimedSpawner {
    private typealias DisclaimFn = @convention(c) (UnsafeMutablePointer<posix_spawnattr_t?>, Int32) -> Int32

    public static func spawnDisclaimed(
        executablePath: String,
        arguments: [String],
        environment: [String: String]
    ) throws -> pid_t {
        var attr: posix_spawnattr_t?
        if posix_spawnattr_init(&attr) != 0 {
            throw GuardTransportError.posix(errno, "posix_spawnattr_init failed")
        }
        defer { posix_spawnattr_destroy(&attr) }

        if let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "responsibility_spawnattrs_setdisclaim") {
            let fn = unsafeBitCast(sym, to: DisclaimFn.self)
            _ = fn(&attr, 1)
        }

        var argv: [UnsafeMutablePointer<CChar>?] = ([executablePath] + arguments).map { strdup($0) }
        argv.append(nil)
        defer { argv.forEach { if let p = $0 { free(p) } } }

        var envp: [UnsafeMutablePointer<CChar>?] = environment.map { strdup("\($0.key)=\($0.value)") }
        envp.append(nil)
        defer { envp.forEach { if let p = $0 { free(p) } } }

        var pid: pid_t = 0
        let rc = posix_spawn(&pid, executablePath, nil, &attr, &argv, &envp)
        if rc != 0 {
            throw GuardTransportError.posix(rc, "posix_spawn disclaimed failed")
        }
        return pid
    }
}

/// Unified ONE-Guard macOS resident daemon (`SteeryGuard.app`, `dev.steery.guard`, `LSUIElement=true`).
/// Holds all TCC permissions, Keychain/Secure Enclave custody, runtime menu bar item, active
/// meeting recordings, `Cmd+V` push paste, Touch ID/Secret/URL/Update/Crash sheets, and `~/.config/steery/run/guard.sock`.
@MainActor
public final class GuardDaemonHost {
    public let mode: GuardMode
    public let socketPath: String
    public let guardVersion: String
    public let vault: GuardSecretVault
    public let urlPolicy: GuardURLPolicyStore
    public let touchID: TouchIDConfirmationController
    public let secretEntry: GuardSecretEntryController
    public let urlConsent: GuardURLConsentController
    public let updateApproval: GuardUpdateApprovalController
    public let crashRecovery: GuardCrashRecoveryController
    public let pasteHotkey: GuardPasteHotkeyController
    public let features: GuardMacFeatureRouter

    private var listenFD: Int32 = -1
    private var uiMonitorSource: DispatchSourceProcess?

    public init(
        mode: GuardMode = .strictByok,
        socketPath: String = GuardDaemonHost.defaultSocketPath(),
        guardVersion: String = "guard-v1.0.0"
    ) {
        self.mode = mode
        self.socketPath = socketPath
        self.guardVersion = guardVersion
        let vault = GuardSecretVault()
        let urlPolicy = GuardURLPolicyStore()
        let touchID = TouchIDConfirmationController()
        let secretEntry = GuardSecretEntryController(vault: vault)
        let urlConsent = GuardURLConsentController(policy: urlPolicy)
        self.vault = vault
        self.urlPolicy = urlPolicy
        self.touchID = touchID
        self.secretEntry = secretEntry
        self.urlConsent = urlConsent
        self.updateApproval = GuardUpdateApprovalController(touchID: touchID)
        self.crashRecovery = GuardCrashRecoveryController()
        self.pasteHotkey = GuardPasteHotkeyController()
        self.features = GuardMacFeatureRouter(
            touchID: touchID,
            secretEntry: secretEntry,
            urlConsent: urlConsent
        )
    }

    public static func defaultSocketPath() -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return "\(home)/.config/steery/run/guard.sock"
    }

    /// Binds `~/.config/steery/run/guard.sock` inside a verified owner-only `0700` directory
    /// via a staged sibling path (`chmod 0600` -> `listen` -> atomic `rename`) so the published
    /// socket inode is `0600` from creation without mutating process-global `umask`.
    public func bindSocket() throws -> Int32 {
        let dir = (socketPath as NSString).deletingLastPathComponent
        let expectedUID = Darwin.geteuid()

        var dirStat = stat()
        let dirLstatRC = dir.withCString { Darwin.lstat($0, &dirStat) }
        if dirLstatRC != 0 {
            if errno != ENOENT {
                throw GuardTransportError.posix(errno, "lstat guard run directory failed")
            }
            try FileManager.default.createDirectory(
                atPath: dir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } else {
            guard (dirStat.st_mode & S_IFMT) == S_IFDIR else {
                throw GuardTransportError.invalidEnvelope("guard run directory path is not a real directory")
            }
            guard dirStat.st_uid == expectedUID else {
                throw GuardTransportError.invalidEnvelope("guard run directory is not owned by current user")
            }
        }

        if dir.withCString({ Darwin.chmod($0, 0o700) }) != 0 {
            throw GuardTransportError.posix(errno, "chmod 0700 on guard run directory failed")
        }
        guard dir.withCString({ Darwin.lstat($0, &dirStat) }) == 0,
              (dirStat.st_mode & S_IFMT) == S_IFDIR,
              dirStat.st_uid == expectedUID,
              (dirStat.st_mode & 0o077) == 0 else {
            throw GuardTransportError.invalidEnvelope("guard run directory failed 0700 owner verification")
        }

        var existingStat = stat()
        if socketPath.withCString({ Darwin.lstat($0, &existingStat) }) == 0 {
            guard (existingStat.st_mode & S_IFMT) == S_IFSOCK,
                  existingStat.st_uid == expectedUID else {
                throw GuardTransportError.invalidEnvelope("refusing to unlink non-socket or foreign path at \(socketPath)")
            }
            if socketPath.withCString({ Darwin.unlink($0) }) != 0 && errno != ENOENT {
                throw GuardTransportError.posix(errno, "unlink stale guard.sock failed")
            }
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw GuardTransportError.posix(errno, "socket(AF_UNIX) failed")
        }
        _ = Darwin.fcntl(fd, F_SETFD, FD_CLOEXEC)

        let tempPath = "\(dir)/.g\(String(format: "%08x", UInt32.random(in: 0...UInt32.max)))"
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(tempPath.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
        guard pathBytes.count <= maxLen else {
            Darwin.close(fd)
            throw GuardTransportError.invalidEnvelope("guard socket path exceeds sun_path")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (i, b) in pathBytes.enumerated() {
                raw[i] = b
            }
        }

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if bindRC != 0 {
            let bindErr = errno
            Darwin.close(fd)
            throw GuardTransportError.posix(bindErr, "bind staged guard.sock failed")
        }

        if tempPath.withCString({ Darwin.chmod($0, 0o600) }) != 0 {
            let err = errno
            Darwin.close(fd)
            _ = tempPath.withCString { Darwin.unlink($0) }
            throw GuardTransportError.posix(err, "chmod 0600 staged guard.sock failed")
        }

        var stagedStat = stat()
        guard tempPath.withCString({ Darwin.lstat($0, &stagedStat) }) == 0,
              (stagedStat.st_mode & S_IFMT) == S_IFSOCK,
              stagedStat.st_uid == expectedUID,
              (stagedStat.st_mode & 0o777) == 0o600 else {
            Darwin.close(fd)
            _ = tempPath.withCString { Darwin.unlink($0) }
            throw GuardTransportError.invalidEnvelope("staged guard.sock failed 0600 owner verification")
        }

        if Darwin.listen(fd, 8) != 0 {
            let err = errno
            Darwin.close(fd)
            _ = tempPath.withCString { Darwin.unlink($0) }
            throw GuardTransportError.posix(err, "listen guard.sock failed")
        }

        let renameRC = tempPath.withCString { src in
            socketPath.withCString { dst in
                Darwin.rename(src, dst)
            }
        }
        if renameRC != 0 {
            let err = errno
            Darwin.close(fd)
            _ = tempPath.withCString { Darwin.unlink($0) }
            throw GuardTransportError.posix(err, "atomic rename guard.sock failed")
        }

        var sockStat = stat()
        guard socketPath.withCString({ Darwin.lstat($0, &sockStat) }) == 0,
              (sockStat.st_mode & S_IFMT) == S_IFSOCK,
              sockStat.st_uid == expectedUID,
              (sockStat.st_mode & 0o777) == 0o600,
              sockStat.st_ino == stagedStat.st_ino else {
            Darwin.close(fd)
            _ = socketPath.withCString { Darwin.unlink($0) }
            throw GuardTransportError.invalidEnvelope("bound guard.sock failed 0600 owner verification")
        }

        self.listenFD = fd
        return fd
    }

    /// Validates that a peer's kernel-attested effective UID matches this Guard daemon's UID/EUID.
    public static func validatePeerUID(
        _ peerUID: uid_t,
        expectedUID: uid_t = Darwin.getuid(),
        expectedEUID: uid_t = Darwin.geteuid()
    ) throws {
        guard peerUID == expectedUID && peerUID == expectedEUID else {
            throw GuardTransportError.invalidEnvelope(
                "peer effective UID \(peerUID) does not match guard UID \(expectedUID)/\(expectedEUID)"
            )
        }
    }

    /// Verifies external kernel confinement and same-user UID of a connected `SteeryUI` peer via
    /// `LOCAL_PEERCRED` + `LOCAL_PEERPID` + Rust `steery_guard_verify_peer_confinement_json`
    /// (never trusting self-reported health!).
    public func verifyPeerAndBuildReadyEnvelope(
        peerFD: Int32,
        allowUnconfinedInDebug: Bool = false
    ) throws -> (pid: UInt32, ready: GuardWireEnvelope) {
        let peerUID = try GuardIpcTransport.peerEffectiveUID(of: peerFD)
        try Self.validatePeerUID(peerUID)

        let pid = try GuardIpcTransport.peerPID(of: peerFD)
        let conf = try SteeryGuardCoreFFI.verifyPeerConfinement(pid: pid)
        let allowUnconfined: Bool
        #if DEBUG
        allowUnconfined = allowUnconfinedInDebug
        #else
        allowUnconfined = false
        #endif
        if !(conf.ok && conf.networkBlockedByKernel == true) && !allowUnconfined {
            throw GuardTransportError.invalidEnvelope(
                conf.error ?? "peer PID \(pid) failed external kernel sandbox_check"
            )
        }

        let locale = GuardHostLocaleSnapshot.captureCurrent()
        let saved = features.currentSavedOpenWindows()
        let savedJSON = (try? String(data: JSONEncoder().encode(saved), encoding: .utf8)) ?? "[]"

        let ready = GuardWireEnvelope(
            id: 1,
            kind: .evt,
            op: .sysGuardReady,
            body: [
                "mode": .string(mode.rawValue),
                "tz": .string(locale.tz),
                "locale": .string(locale.appleLocale),
                "languages": .array(locale.appleLanguages.map { .string($0) }),
                "theme": .string(locale.theme),
                "guard_version": .string(guardVersion),
                "saved_open_windows_json": .string(savedJSON),
            ]
        )
        return (pid, ready)
    }

    /// Watches locked `SteeryUI` PID so if it crashes or is killed by Seatbelt, resident
    /// `SteeryGuard.app` stays alive, keeps active meeting recordings running, and opens Crash Recovery.
    public func watchLockedUIProcess(
        pid: pid_t,
        onReopen: @escaping @MainActor () -> Void,
        onCheckUpdates: @escaping @MainActor () -> Void
    ) {
        uiMonitorSource?.cancel()
        let src = DispatchSource.makeProcessSource(identifier: pid, eventMask: .exit, queue: .main)
        src.setEventHandler { [weak self] in
            guard let self else { return }
            self.pasteHotkey.stop()
            let report = GuardCrashReport(
                exitCode: -1,
                terminationSignal: nil,
                summary: "SteeryUI (PID \(pid)) exited unexpectedly.",
                meetingRecordingActive: self.features.audioState.recording
            )
            self.crashRecovery.show(
                report: report,
                onCheckUpdates: onCheckUpdates,
                onReopen: onReopen
            )
        }
        src.resume()
        self.uiMonitorSource = src
    }

    public func stop() {
        uiMonitorSource?.cancel()
        uiMonitorSource = nil
        pasteHotkey.stop()
        if listenFD >= 0 {
            Darwin.close(listenFD)
            listenFD = -1
        }
        Darwin.unlink(socketPath)
    }
}
#endif
