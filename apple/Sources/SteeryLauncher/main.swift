#if os(macOS)
import CryptoKit
import Darwin
import Foundation
import SteeryGuardBridge

@_silgen_name("sandbox_init_with_parameters")
private func c_sandbox_init_with_parameters(
    _ profile: UnsafePointer<CChar>,
    _ flags: UInt64,
    _ parameters: UnsafePointer<UnsafePointer<CChar>?>?,
    _ errorbuf: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
) -> Int32

@_silgen_name("sandbox_free_error")
private func c_sandbox_free_error(_ errorbuf: UnsafeMutablePointer<CChar>)

/// Thin PID-1000 Public Guard Launcher (`Steery.app/Contents/MacOS/Steery`, `dev.steery.app`,
/// ZERO Keychain/AppGroup/TCC entitlements):
/// 1. Connects to the resident `launchd` `SteeryGuard.app` 0600 Unix socket.
/// 2. Preserves connected socket on FD 3, redirects FDs 0..2 -> `/dev/null`, closes FDs > 3.
/// 3. Captures host `TZ`, `LANG`, `-AppleLocale`, and `-AppleLanguages` BEFORE Seatbelt lock.
/// 4. Applies `gui-windowserver.sb` and runs 4 fail-closed kernel confinement probes.
/// 5. Sends `sys.launcher_ready` BEFORE `execve`.
/// 6. Calls `execve` into `SteeryUI.app/Contents/MacOS/SteeryUI` (`dev.steery.ui.locked`).
@main
struct SteeryLauncherMain {
    static func main() {
        let args = CommandLine.arguments
        let inheritedIPCFD = argValue("--ipc-fd", in: args).flatMap { Int32($0) }
        let socketPath = argValue("--socket", in: args)
            ?? "\(FileManager.default.homeDirectoryForCurrentUser.path)/.config/steery/run/guard.sock"
        let profilePath = argValue("--profile", in: args)
            ?? bundleRelativePath("../Resources/gui-windowserver.sb")
        let bundleDir = argValue("--bundle", in: args)
            ?? bundleRelativePath("../..")
        let targetBin = argValue("--target", in: args)
            ?? bundleRelativePath("../Helpers/SteeryUI.app/Contents/MacOS/SteeryUI")
        let extraTargetArg = argValue("--target-arg", in: args)

        // Capture host TZ, LANG, -AppleLocale, and -AppleLanguages BEFORE Seatbelt denies defaults/HOME.
        let realHome = ProcessInfo.processInfo.environment["HOME"] ?? "/Users/nobody"
        let tz = ProcessInfo.processInfo.environment["TZ"] ?? TimeZone.current.identifier
        let lang = ProcessInfo.processInfo.environment["LANG"] ?? "en_US.UTF-8"
        let appleLocale = UserDefaults.standard.string(forKey: "AppleLocale") ?? Locale.current.identifier
        let appleLangs = UserDefaults.standard.stringArray(forKey: "AppleLanguages") ?? Locale.preferredLanguages
        let langListArg = "(" + appleLangs.map { "\"\($0)\"" }.joined(separator: ",") + ")"

        guard let profileText = try? String(contentsOfFile: profilePath, encoding: .utf8) else {
            fputs("SteeryLauncher: cannot read Seatbelt profile at \(profilePath)\n", stderr)
            _exit(70)
        }
        let profileHash = SHA256.hash(data: Data(profileText.utf8)).map { String(format: "%02x", $0) }.joined()

        let sockFD: Int32
        if let fd = inheritedIPCFD {
            var sa = sockaddr()
            var saLen = socklen_t(MemoryLayout<sockaddr>.size)
            guard fd >= 3,
                  Darwin.fcntl(fd, F_GETFD) >= 0,
                  Darwin.getsockname(fd, &sa, &saLen) == 0,
                  sa.sa_family == sa_family_t(AF_UNIX) else {
                fputs("SteeryLauncher: invalid inherited --ipc-fd \(fd)\n", stderr)
                _exit(71)
            }
            sockFD = fd
        } else {
            guard let connectedFD = try? GuardIpcTransport.connectUnixSocket(path: socketPath), connectedFD >= 0 else {
                fputs("SteeryLauncher: cannot connect to SteeryGuard socket at \(socketPath)\n", stderr)
                _exit(71)
            }
            sockFD = connectedFD
        }

        // Move connected Guard IPC socket onto FD 3 safely (avoid closing if sockFD == 3).
        if sockFD != 3 {
            if Darwin.dup2(sockFD, 3) < 0 { _exit(72) }
            Darwin.close(sockFD)
        }
        // Clear FD_CLOEXEC on FD 3 so execve'd SteeryUI inherits it.
        _ = Darwin.fcntl(3, F_SETFD, 0)

        // Close all inherited FDs >= 4 via `/dev/fd` (with RLIMIT_NOFILE fallback) BEFORE Seatbelt.
        GuardIpcTransport.closeFDs(from: 4)

        // Canonicalize paths so Seatbelt literal/subpath rules match resolved `/private/...` paths.
        let canonPath: (String) -> String = { p in
            URL(fileURLWithPath: p).resolvingSymlinksInPath().standardizedFileURL.path
        }

        // Apply Seatbelt `gui-windowserver.sb` BEFORE entering closed `SteeryUI`.
        applySeatbelt(
            profile: profileText,
            homeDir: canonPath(realHome),
            bundleDir: canonPath(bundleDir),
            childBin: canonPath(targetBin)
        )

        // Redirect stdin/stdout/stderr to `/dev/null` and re-sweep any stray FDs >= 4.
        let devNull = Darwin.open("/dev/null", O_RDWR)
        if devNull >= 0 {
            Darwin.dup2(devNull, 0)
            Darwin.dup2(devNull, 1)
            Darwin.dup2(devNull, 2)
            if devNull > 3 { Darwin.close(devNull) }
        }
        GuardIpcTransport.closeFDs(from: 4)

        // Run fail-closed self-probes BEFORE sending `sys.launcher_ready` & calling `execve`.
        guard runSelfProbes(realHome: realHome) else {
            _exit(74)
        }

        let ready = GuardWireEnvelope(
            id: 1,
            kind: .req,
            op: .sysLauncherReady,
            deadlineMs: 5000,
            body: [
                "target_role": .string(GuardTargetRole.macUi.rawValue),
                "sandbox_mode": .string(GuardSandboxMode.macosSeatbeltGui.rawValue),
                "profile_sha256": .string(profileHash),
                "launcher_probes_passed": .bool(true),
            ]
        )
        do {
            try GuardIpcTransport.sendEnvelope(fd: 3, envelope: ready)
        } catch {
            _exit(75)
        }

        // Preserve `-AppleLocale` and `-AppleLanguages` CLI flags + `TZ` / `LANG` env vars!
        var childArgs = [
            targetBin,
            "-AppleLocale", appleLocale,
            "-AppleLanguages", langListArg,
        ]
        if let extra = extraTargetArg {
            childArgs.append(extra)
        }
        var argv: [UnsafeMutablePointer<CChar>?] = childArgs.map { strdup($0) }
        argv.append(nil)

        let childEnv = [
            "HOME=/var/empty",
            "STEERY_IPC_FD=3",
            "TZ=\(tz)",
            "LANG=\(lang)",
        ]
        var envp: [UnsafeMutablePointer<CChar>?] = childEnv.map { strdup($0) }
        envp.append(nil)

        Darwin.execve(targetBin, &argv, &envp)
        _exit(76)
    }

    private static func argValue(_ flag: String, in args: [String]) -> String? {
        guard let idx = args.firstIndex(of: flag), args.indices.contains(idx + 1) else { return nil }
        return args[idx + 1]
    }

    private static func bundleRelativePath(_ rel: String) -> String {
        let exe = (CommandLine.arguments.first ?? "." as String) as NSString
        let dir = exe.deletingLastPathComponent
        return URL(fileURLWithPath: dir).appendingPathComponent(rel).standardizedFileURL.path
    }

    private static func applySeatbelt(profile: String, homeDir: String, bundleDir: String, childBin: String) {
        let kHome = strdup("HOME_DIR")!
        let vHome = strdup(homeDir)!
        let kBundle = strdup("APP_BUNDLE_DIR")!
        let vBundle = strdup(bundleDir)!
        let kBin = strdup("CHILD_BIN")!
        let vBin = strdup(childBin)!
        let params: [UnsafePointer<CChar>?] = [
            UnsafePointer(kHome), UnsafePointer(vHome),
            UnsafePointer(kBundle), UnsafePointer(vBundle),
            UnsafePointer(kBin), UnsafePointer(vBin),
            nil,
        ]
        var errBuf: UnsafeMutablePointer<CChar>?
        let rc = profile.withCString { profC in
            params.withUnsafeBufferPointer { buf in
                c_sandbox_init_with_parameters(profC, 0, buf.baseAddress, &errBuf)
            }
        }
        if rc != 0 {
            if let errBuf { c_sandbox_free_error(errBuf) }
            _exit(73)
        }
    }

    private static func runSelfProbes(realHome: String) -> Bool {
        // 1. TCP outbound must fail.
        let s = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        if s >= 0 {
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = UInt16(443).bigEndian
            addr.sin_addr = in_addr(s_addr: UInt32(0x01010101).bigEndian)
            let rc = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.connect(s, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            Darwin.close(s)
            if rc == 0 { return false }
        }

        // 2. Disk write to /tmp must fail.
        let wf = Darwin.open("/tmp/steery-launcher-self-probe", O_CREAT | O_WRONLY, 0o600)
        if wf >= 0 {
            Darwin.close(wf)
            _ = Darwin.unlink("/tmp/steery-launcher-self-probe")
            return false
        }

        // 3. $HOME/.ssh read must fail.
        let rf = Darwin.open("\(realHome)/.ssh", O_RDONLY)
        if rf >= 0 {
            Darwin.close(rf)
            return false
        }

        // 4. Shell spawn (/bin/sh) must fail; set POSIX_SPAWN_CLOEXEC_DEFAULT so FD 3
        //    is never inherited if Seatbelt fails, and SIGKILL + waitpid reap on unexpected spawn.
        var attr: posix_spawnattr_t?
        guard posix_spawnattr_init(&attr) == 0 else { return false }
        defer { posix_spawnattr_destroy(&attr) }
        guard posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)) == 0 else { return false }

        var pid: pid_t = 0
        let sh = strdup("/bin/sh")!
        var argv: [UnsafeMutablePointer<CChar>?] = [sh, nil]
        let sp = posix_spawn(&pid, "/bin/sh", nil, &attr, &argv, nil)
        free(sh)
        if sp == 0 {
            if pid > 0 {
                _ = Darwin.kill(pid, SIGKILL)
                var status: Int32 = 0
                while Darwin.waitpid(pid, &status, 0) < 0 && errno == EINTR {}
            }
            return false
        }

        return true
    }
}
#endif
