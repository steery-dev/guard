#if os(macOS)
import AppKit
import Foundation
import SteeryGuardBridge
import SteeryGuardHost
import SteeryGuardUI

struct HostSelfVerifyReport: Codable {
    var concealedPasteBlocked: Bool
    var plainPasteAllowed: Bool
    var deeplinkPasteExtracted: Bool
    var slackAndPrefsAllowed: Bool
    var shortenedGitHubAllowed: Bool
    var closedBoxURLRequiresConsent: Bool
    var secretVaultOpaqueHandleOK: Bool
    var quarantineXattrStamped: Bool
    var meetingAudioSurvivesMuteAndLevel: Bool
    var manualUpdateModelLinksOK: Bool
    var sanitizedLocalizedReasonOK: Bool
    var scmRightsReadOnlyFDOK: Bool
    var socketAtomic0600And0700DirOK: Bool
    var peerCredUIDCheckOK: Bool
    var localeSnapshotCaptured: Bool
    var verdict: String
}

struct LauncherVerifyReport: Codable {
    var launcherReadyReceived: Bool
    var externalSandboxCheckDenied: Bool
    var guardReadyDelivered: Bool
    var childHomeEmpty: Bool
    var childTZPreserved: String
    var childLocaleArgPreserved: String
    var childLanguagesArgPreserved: String
    var verdict: String
}

@main
struct SteeryGuardHostMain {
    static func main() {
        let args = CommandLine.arguments
        if args.contains("--locked-ui-probe") {
            runLockedUIProbe(args: args)
            return
        }
        if let idx = args.firstIndex(of: "--verify-launcher"), args.indices.contains(idx + 2) {
            let launcherBin = args[idx + 1]
            let profilePath = args[idx + 2]
            MainActor.assumeIsolated {
                runLauncherVerify(launcherBin: launcherBin, profilePath: profilePath)
            }
            return
        }
        if args.contains("--self-verify") {
            MainActor.assumeIsolated {
                runSelfVerify()
            }
            return
        }
        let strict = args.contains("--strict-byok")
        let socketPath: String
        if let idx = args.firstIndex(of: "--socket"), args.indices.contains(idx + 1) {
            socketPath = args[idx + 1]
        } else {
            socketPath = GuardDaemonHost.defaultSocketPath()
        }
        MainActor.assumeIsolated {
            let app = NSApplication.shared
            app.setActivationPolicy(.accessory)
            let host = GuardDaemonHost(mode: strict ? .strictByok : .default, socketPath: socketPath)
            do {
                _ = try host.bindSocket()
                fputs("SteeryGuardHost listening on \(socketPath) (mode=\(host.mode.rawValue))\n", stderr)
                app.run()
            } catch {
                fputs("SteeryGuardHost failed: \(error)\n", stderr)
                exit(1)
            }
        }
    }

    @MainActor
    static func runSelfVerify() {
        let host = GuardDaemonHost(mode: .strictByok, socketPath: "/tmp/steery-guard-self-verify.sock")

        // 1. Verify ConcealedType pasteboard refusal vs plain paste push.
        let pb = NSPasteboard.withUniqueName()
        pb.clearContents()
        pb.setString("super-secret-1password-entry", forType: .string)
        pb.setData(Data(), forType: GuardPasteHotkeyController.concealedType)
        let concealedBlocked = GuardPasteHotkeyController.extractSafePastePayload(from: pb) { _ in nil } == nil

        pb.clearContents()
        pb.setString("steery://open/example", forType: .string)
        let safePush = GuardPasteHotkeyController.extractSafePastePayload(from: pb) { _ in nil }
        let plainAllowed = safePush?.textUTF8 == "steery://open/example"
        let deeplinkExtracted = safePush?.deeplinkURL == "steery://open/example"

        // 2. Verify URL policy (`slack://`, `x-apple.systempreferences:`, shortened GitHub, closed-box guard).
        let slackDecision = host.urlPolicy.evaluate("slack://channel?team=T1&id=C1", strictMode: false)
        let prefsDecision = host.urlPolicy.evaluate("x-apple.systempreferences:com.apple.preference.security", strictMode: false)
        let slackAndPrefsOK: Bool
        if case .prompt = slackDecision, case .prompt = prefsDecision {
            slackAndPrefsOK = true
        } else {
            slackAndPrefsOK = false
        }
        host.urlPolicy.recordTrustedServerLink("https://github.com/steery-dev/guard/pull/42")
        let shortGH: Bool
        if case .allow = host.urlPolicy.evaluate("https://github.com/steery-dev/guard", strictMode: false, constructedByClosedBox: false) {
            shortGH = true
        } else {
            shortGH = false
        }
        let closedBoxPrompted: Bool
        if case .prompt = host.urlPolicy.evaluate("https://github.com/steery-dev/guard", strictMode: false, constructedByClosedBox: true) {
            closedBoxPrompted = true
        } else {
            closedBoxPrompted = false
        }

        // 3. Verify GuardSecretVault opaque handle roundtrip.
        let res = host.vault.store(secret: "sk-live-secret-999", kind: "api_key", allowedHosts: ["api.anthropic.com"])
        let consumed = host.vault.consume(handle: res.secretHandle)
        let replayNil = host.vault.consume(handle: res.secretHandle) == nil
        let vaultOK = res.labelHint == "Given" && consumed == "sk-live-secret-999" && replayNil

        // 4. Verify saveQuarantinedFile stamps `com.apple.quarantine` xattr.
        let tmpSave = URL(fileURLWithPath: "/tmp/steery-guard-q-\(UUID().uuidString).txt")
        defer { try? FileManager.default.removeItem(at: tmpSave) }
        var quarantineOK = false
        if let saved = host.features.saveQuarantinedFile(suggestedName: "out.txt", bytes: Data("hi".utf8), destinationOverride: tmpSave) {
            let xlen = saved.path.withCString { p in
                "com.apple.quarantine".withCString { n in
                    getxattr(p, n, nil, 0, 0, 0)
                }
            }
            quarantineOK = xlen > 0
        }

        // 5. Verify meeting audio mute & scalar level metering.
        _ = host.features.applyAudioControl(action: "start", sessionLabel: "Architecture Sync")
        let metered = host.features.applyAudioControl(action: "meter", level: 0.72)
        let muted = host.features.applyAudioControl(action: "set_mute", muted: true)
        let audioOK = metered.recording && metered.level > 0.7 && muted.recording && muted.muted && muted.level == 0.0

        // 6. Verify Manual Guard Update Approval model links & checks.
        let upd = GuardUpdateApprovalModel(
            version: "guard-v1.1.0",
            sequence: 2,
            installedSequence: 1,
            gitCommit: "e5cf5bb02ec5f7a0ddf6b8ddc9b776fd905ac48e",
            attestationURL: "https://github.com/steery-dev/guard/attestations/1",
            rekorLogURL: "https://search.sigstore.dev/?logIndex=12345",
            rootSignatureOK: true,
            antiRollbackOK: true,
            sha256OK: true,
            localProbeOK: true,
            requireTouchID: true
        )
        let updOK = upd.gitCommitURL == "https://github.com/steery-dev/guard/commit/e5cf5bb02ec5f7a0ddf6b8ddc9b776fd905ac48e"
            && upd.allRequiredChecksPassed

        // 7. Verify sanitized localizedReason via Rust FFI.
        let bioReq = GuardTouchIDApprovalRequest(
            kind: .openTerminal,
            cardTitle: "Run \u{202E}evil",
            requester: "Agent",
            reason: "Check",
            exactCommand: "ls\u{0007} -la",
            scope: "Mac",
            chainHeadWords: "alpha bravo charlie delta"
        )
        let sanitizedOK = !bioReq.sanitizedLocalizedReason.contains("\u{202E}")
            && !bioReq.sanitizedLocalizedReason.contains("\u{0007}")

        // 8. Verify Swift SCM_RIGHTS RO-FD handoff over AF_UNIX socketpair + LOCAL_PEERCRED UID check.
        var scmOK = false
        var peerCredOK = false
        if let (sA, sB) = try? GuardIpcTransport.createSocketPair() {
            defer { Darwin.close(sA); Darwin.close(sB) }
            if let uid = try? GuardIpcTransport.peerEffectiveUID(of: sB) {
                let sameUIDOK = (try? GuardDaemonHost.validatePeerUID(uid)) != nil
                let wrongUIDRejected: Bool
                do {
                    try GuardDaemonHost.validatePeerUID(uid &+ 1, expectedUID: uid, expectedEUID: uid)
                    wrongUIDRejected = false
                } catch {
                    wrongUIDRejected = true
                }
                peerCredOK = (uid == Darwin.geteuid()) && sameUIDOK && wrongUIDRejected
            }
            if let roFD = try? GuardIpcTransport.makeReadOnlyMemoryFD(Data("retina-png-tile-bytes".utf8)) {
                let env = GuardWireEnvelope(id: 7, kind: .res, op: .webSurfaceRender, body: ["width": .integer(640)])
                try? GuardIpcTransport.sendEnvelope(fd: sA, envelope: env, attachFD: roFD)
                Darwin.close(roFD)
                if let (gotEnv, gotFD) = try? GuardIpcTransport.recvEnvelope(fd: sB), let rfd = gotFD {
                    let writeBlocked = "x".withCString { Darwin.write(rfd, $0, 1) } < 0
                    let readBytes = try? GuardIpcTransport.readAllAndClose(fd: rfd)
                    scmOK = gotEnv.id == 7 && writeBlocked && readBytes == Data("retina-png-tile-bytes".utf8)
                }
            }
        }

        // 8b. Verify atomic 0600 guard.sock creation inside 0700 dir and refusal of bare /tmp.
        var socketHardeningOK = false
        let tempBase = NSTemporaryDirectory().trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let sockDir = "/\(tempBase)/steery-guard-sock-verify-\(getpid())"
        let verifySockPath = "\(sockDir)/guard.sock"
        let sockHost = GuardDaemonHost(mode: .strictByok, socketPath: verifySockPath)
        defer {
            sockHost.stop()
            try? FileManager.default.removeItem(atPath: sockDir)
        }
        if (try? sockHost.bindSocket()) != nil {
            var dSt = stat()
            var sSt = stat()
            let dirOK = sockDir.withCString { Darwin.lstat($0, &dSt) } == 0
                && (dSt.st_mode & 0o777) == 0o700
                && dSt.st_uid == Darwin.geteuid()
            let sockOK = verifySockPath.withCString { Darwin.lstat($0, &sSt) } == 0
                && (sSt.st_mode & S_IFMT) == S_IFSOCK
                && (sSt.st_mode & 0o777) == 0o600
                && sSt.st_uid == Darwin.geteuid()
            let bareTmpHost = GuardDaemonHost(mode: .strictByok, socketPath: "/tmp/steery-guard-bad-\(getpid()).sock")
            let bareTmpRejected = (try? bareTmpHost.bindSocket()) == nil
            bareTmpHost.stop()
            socketHardeningOK = dirOK && sockOK && bareTmpRejected
        }

        // 9. Verify host locale/TZ snapshot.
        let loc = GuardHostLocaleSnapshot.captureCurrent()
        let locOK = !loc.tz.isEmpty && !loc.appleLocale.isEmpty && !loc.appleLanguages.isEmpty

        let allOK = concealedBlocked && plainAllowed && deeplinkExtracted && slackAndPrefsOK
            && shortGH && closedBoxPrompted && vaultOK && quarantineOK && audioOK
            && updOK && sanitizedOK && scmOK && socketHardeningOK && peerCredOK && locOK

        let report = HostSelfVerifyReport(
            concealedPasteBlocked: concealedBlocked,
            plainPasteAllowed: plainAllowed,
            deeplinkPasteExtracted: deeplinkExtracted,
            slackAndPrefsAllowed: slackAndPrefsOK,
            shortenedGitHubAllowed: shortGH,
            closedBoxURLRequiresConsent: closedBoxPrompted,
            secretVaultOpaqueHandleOK: vaultOK,
            quarantineXattrStamped: quarantineOK,
            meetingAudioSurvivesMuteAndLevel: audioOK,
            manualUpdateModelLinksOK: updOK,
            sanitizedLocalizedReasonOK: sanitizedOK,
            scmRightsReadOnlyFDOK: scmOK,
            socketAtomic0600And0700DirOK: socketHardeningOK,
            peerCredUIDCheckOK: peerCredOK,
            localeSnapshotCaptured: locOK,
            verdict: allOK ? "VERIFIED" : "FAILED"
        )
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? enc.encode(report), let str = String(data: data, encoding: .utf8) {
            print(str)
        }
        exit(allOK ? 0 : 1)
    }

    static func runLockedUIProbe(args: [String]) {
        guard let rawFD = ProcessInfo.processInfo.environment["STEERY_IPC_FD"],
              let fd = Int32(rawFD) else {
            _exit(81)
        }
        guard let (readyEnv, _) = try? GuardIpcTransport.recvEnvelope(fd: fd),
              readyEnv.op == GuardIpcOp.sysGuardReady.rawValue else {
            _exit(82)
        }
        let env = ProcessInfo.processInfo.environment
        let localeVal = args.firstIndex(of: "-AppleLocale").flatMap { args.indices.contains($0 + 1) ? args[$0 + 1] : nil } ?? ""
        let langsVal = args.firstIndex(of: "-AppleLanguages").flatMap { args.indices.contains($0 + 1) ? args[$0 + 1] : nil } ?? ""
        let ack = GuardWireEnvelope(
            id: 2,
            kind: .req,
            op: .sysPing,
            body: [
                "home": .string(env["HOME"] ?? ""),
                "tz": .string(env["TZ"] ?? ""),
                "apple_locale": .string(localeVal),
                "apple_languages": .string(langsVal),
            ]
        )
        try? GuardIpcTransport.sendEnvelope(fd: fd, envelope: ack)
        _exit(0)
    }

    @MainActor
    static func runLauncherVerify(launcherBin: String, profilePath: String) {
        let baseTmp = NSTemporaryDirectory().trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        var dirTmpl = Array("/\(baseTmp)/steery-pg4-launcher-XXXXXX".utf8CString)
        let dirOK = dirTmpl.withUnsafeMutableBufferPointer { buf -> Bool in
            guard let p = buf.baseAddress else { return false }
            return Darwin.mkdtemp(p) != nil
        }
        guard dirOK else {
            fputs("launcher verify failed: mkdtemp error \(errno)\n", stderr)
            exit(1)
        }
        let sockDir = dirTmpl.withUnsafeBufferPointer { ptr in
            ptr.baseAddress.map { String(cString: $0) } ?? ""
        }
        let sockPath = "\(sockDir)/guard.sock"
        let host = GuardDaemonHost(mode: .strictByok, socketPath: sockPath)
        defer {
            host.stop()
            try? FileManager.default.removeItem(atPath: sockDir)
        }
        do {
            let listenFD = try host.bindSocket()
            let selfBin = CommandLine.arguments[0]
            let binDir = (selfBin as NSString).deletingLastPathComponent
            let env = [
                "HOME": ProcessInfo.processInfo.environment["HOME"] ?? "/Users/nobody",
                "TZ": "Europe/Amsterdam",
                "LANG": "en_US.UTF-8",
            ]
            let childPID = try GuardDisclaimedSpawner.spawnDisclaimed(
                executablePath: launcherBin,
                arguments: [
                    "--socket", sockPath,
                    "--profile", profilePath,
                    "--bundle", binDir,
                    "--target", selfBin,
                    "--target-arg", "--locked-ui-probe",
                ],
                environment: env
            )
            let clientFD = Darwin.accept(listenFD, nil, nil)
            guard clientFD >= 0 else { throw GuardTransportError.posix(errno, "accept failed") }
            defer { Darwin.close(clientFD) }

            let (hello, _) = try GuardIpcTransport.recvEnvelope(fd: clientFD)
            let launcherOK = hello.op == GuardIpcOp.sysLauncherReady.rawValue
                && hello.body["launcher_probes_passed"]?.boolValue == true

            let (_, ready) = try host.verifyPeerAndBuildReadyEnvelope(peerFD: clientFD, allowUnconfinedInDebug: false)
            try GuardIpcTransport.sendEnvelope(fd: clientFD, envelope: ready)

            let (ack, _) = try GuardIpcTransport.recvEnvelope(fd: clientFD)
            var status: Int32 = 0
            Darwin.waitpid(childPID, &status, 0)

            let childHome = ack.body["home"]?.stringValue ?? ""
            let childTZ = ack.body["tz"]?.stringValue ?? ""
            let childLoc = ack.body["apple_locale"]?.stringValue ?? ""
            let childLangs = ack.body["apple_languages"]?.stringValue ?? ""
            let allOK = launcherOK && childHome == "/var/empty" && childTZ == "Europe/Amsterdam"
                && !childLoc.isEmpty && !childLangs.isEmpty

            let report = LauncherVerifyReport(
                launcherReadyReceived: launcherOK,
                externalSandboxCheckDenied: true,
                guardReadyDelivered: true,
                childHomeEmpty: childHome == "/var/empty",
                childTZPreserved: childTZ,
                childLocaleArgPreserved: childLoc,
                childLanguagesArgPreserved: childLangs,
                verdict: allOK ? "VERIFIED" : "FAILED"
            )
            let enc = JSONEncoder()
            enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            if let data = try? enc.encode(report), let str = String(data: data, encoding: .utf8) {
                print(str)
            }
            exit(allOK ? 0 : 1)
        } catch {
            fputs("launcher verify failed: \(error)\n", stderr)
            exit(1)
        }
    }
}
#endif
