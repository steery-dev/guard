#if os(macOS)
import AppKit
import CryptoKit
import Darwin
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
    var closedBoxSteeryURLRequiresConsent: Bool
    var spoofedSourceOpenURLBlockedOK: Bool
    var secretVaultOpaqueHandleOK: Bool
    var quarantineXattrStamped: Bool
    var meetingAudioSurvivesMuteAndLevel: Bool
    var manualUpdateModelLinksOK: Bool
    var sanitizedLocalizedReasonOK: Bool
    var scmRightsReadOnlyFDOK: Bool
    var scmRightsDrainAndErrorCleanupOK: Bool
    var socketAtomic0600And0700DirOK: Bool
    var unboundStopPreservesForeignPathOK: Bool
    var peerCredUIDCheckOK: Bool
    var localeSnapshotCaptured: Bool
    var liveAcceptAndMultiplexIpcOK: Bool
    var pastePushDeliveredOK: Bool
    var kvDeleteRemovesKeyOK: Bool
    var rustEgressAllowlistAndCardSigningOK: Bool
    var cardAnswerBypassBlockedAndSignedSealedOK: Bool
    var cardAnswerVerifiedCardAndTouchIDOK: Bool
    var terminalRequiresVerifiedChainHeadOK: Bool
    var singleFlightInteractiveSheetOK: Bool
    var watchdogDetectsSelfPIDOverlayOK: Bool
    var verdict: String
}

struct LauncherVerifyReport: Codable {
    var launcherReadyReceived: Bool
    var externalSandboxCheckDenied: Bool
    var peerIdentityVerified: Bool
    var unpinnedPeerRejected: Bool
    var guardReadyDelivered: Bool
    var childHomeEmpty: Bool
    var highFDClosed: Bool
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
        let socketPath = argValue("--socket", in: args) ?? GuardDaemonHost.defaultSocketPath()
        let webSocketPath = argValue("--web-socket", in: args) ?? GuardDaemonHost.defaultWebHostSocketPath()
        let upstreamURL = (argValue("--upstream", in: args) ?? ProcessInfo.processInfo.environment["STEERY_SERVER_URL"])
            .flatMap(URL.init(string:))
        let allowedPeerBinaries = argValues("--allowed-peer-binary", in: args)
        let allowedPeerTeamID = argValue("--allowed-peer-team-id", in: args)
        let allowedPeerIdentifiers = argValues("--allowed-peer-identifier", in: args)
        #if DEBUG
        let allowUnconfined = args.contains("--allow-unconfined-debug")
        #else
        let allowUnconfined = false
        #endif

        MainActor.assumeIsolated {
            let app = NSApplication.shared
            app.setActivationPolicy(.accessory)
            var peerPins: [SteeryGuardCoreFFI.PeerIdentityPin] = []
            for path in allowedPeerBinaries {
                do {
                    peerPins.append(try .forBinary(atPath: path))
                } catch {
                    fputs("SteeryGuardHost failed: invalid --allowed-peer-binary \(path): \(error)\n", stderr)
                    exit(1)
                }
            }
            if let teamID = allowedPeerTeamID {
                let idents = allowedPeerIdentifiers.isEmpty
                    ? ["dev.steery.app", "dev.steery.ui.locked"]
                    : allowedPeerIdentifiers
                for ident in idents {
                    peerPins.append(.macTeamAndIdentifier(teamID: teamID, signingIdentifier: ident))
                }
            }
            let host = GuardDaemonHost(
                mode: strict ? .strictByok : .default,
                socketPath: socketPath,
                webHostSocketPath: webSocketPath,
                upstreamBaseURL: upstreamURL,
                allowedPeerPins: peerPins
            )
            do {
                _ = try host.startServing(allowUnconfinedInDebug: allowUnconfined)
                fputs("SteeryGuardHost accepting IPC connections on \(socketPath) (mode=\(host.mode.rawValue))\n", stderr)
                app.run()
            } catch {
                fputs("SteeryGuardHost failed: \(error)\n", stderr)
                exit(1)
            }
        }
    }

    private static func argValue(_ flag: String, in args: [String]) -> String? {
        guard let idx = args.firstIndex(of: flag), args.indices.contains(idx + 1) else { return nil }
        return args[idx + 1]
    }

    private static func argValues(_ flag: String, in args: [String]) -> [String] {
        var values: [String] = []
        var i = 0
        while i < args.count {
            if args[i] == flag, i + 1 < args.count {
                values.append(args[i + 1])
                i += 2
            } else {
                i += 1
            }
        }
        return values
    }

    private static func makePrivateTempDir(prefix: String) -> String? {
        let baseTmp = NSTemporaryDirectory().trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        var dirTmpl = Array("/\(baseTmp)/\(prefix)-XXXXXX".utf8CString)
        let ok = dirTmpl.withUnsafeMutableBufferPointer { buf -> Bool in
            guard let p = buf.baseAddress else { return false }
            return Darwin.mkdtemp(p) != nil
        }
        guard ok else { return nil }
        return dirTmpl.withUnsafeBufferPointer { ptr in
            ptr.baseAddress.map { String(cString: $0) }
        }
    }

    @MainActor
    static func runSelfVerify() {
        let liveSockDir = makePrivateTempDir(prefix: "steery-guard-self-verify") ?? "/tmp/steery-guard-self-verify-\(getpid())"
        let sockPath = "\(liveSockDir)/guard.sock"
        let host = GuardDaemonHost(mode: .strictByok, socketPath: sockPath)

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
        let steeryClosedBoxPrompted: Bool
        if case .prompt = host.urlPolicy.evaluate("steery://open/evil", strictMode: false, constructedByClosedBox: true) {
            steeryClosedBoxPrompted = true
        } else {
            steeryClosedBoxPrompted = false
        }
        let steeryStrictPrompted: Bool
        if case .prompt = host.urlPolicy.evaluate("steery://open/evil", strictMode: true, constructedByClosedBox: false) {
            steeryStrictPrompted = true
        } else {
            steeryStrictPrompted = false
        }
        let steeryRenderedDefaultAllowed: Bool
        if case .allow = host.urlPolicy.evaluate("steery://open/ok", strictMode: false, constructedByClosedBox: false) {
            steeryRenderedDefaultAllowed = true
        } else {
            steeryRenderedDefaultAllowed = false
        }
        let closedBoxSteeryConsentOK = steeryClosedBoxPrompted && steeryStrictPrompted && steeryRenderedDefaultAllowed

        // 3. Verify GuardSecretVault opaque handle roundtrip.
        let res = host.vault.store(secret: "sk-live-secret-999", kind: "api_key", allowedHosts: ["api.anthropic.com"])
        let consumed = host.vault.consume(handle: res.secretHandle)
        let replayNil = host.vault.consume(handle: res.secretHandle) == nil
        let vaultOK = res.labelHint == "Given" && consumed == "sk-live-secret-999" && replayNil

        // 4. Verify saveQuarantinedFile stamps `com.apple.quarantine` xattr.
        let tmpSave = URL(fileURLWithPath: "\(liveSockDir)/steery-guard-q-\(UUID().uuidString).txt")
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

        // 8. Verify Swift SCM_RIGHTS RO-FD handoff over AF_UNIX socketpair + LOCAL_PEERCRED UID check,
        //    plus multi-FD/split-header draining, zero-FD cmsg rejection, and error FD cleanup.
        var scmOK = false
        var scmDrainAndErrorCleanupOK = false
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

            // 8a. Multi-FD cmsg + split-header FD draining, zero-FD cmsg rejection, and decode-error cleanup.
            let zeroFDCmsgOK: Bool = {
                let hdrAlign = (MemoryLayout<cmsghdr>.size + 3) & ~3
                var buf = [UInt8](repeating: 0, count: hdrAlign + MemoryLayout<Int32>.size)
                var hdr = cmsghdr(
                    cmsg_len: socklen_t(hdrAlign),
                    cmsg_level: SOL_SOCKET,
                    cmsg_type: SCM_RIGHTS
                )
                _ = buf.withUnsafeMutableBytes { raw in
                    memcpy(raw.baseAddress!, &hdr, MemoryLayout<cmsghdr>.size)
                }
                var parsedFD: Int32?
                buf.withUnsafeBytes { raw in
                    GuardIpcTransport.drainScmRightsControlBuffer(raw, controlLength: raw.count, into: &parsedFD)
                }
                return parsedFD == nil
            }()

            var multiAndSplitDrainOK = false
            if let f1 = try? GuardIpcTransport.makeReadOnlyMemoryFD(Data("one".utf8)),
               let f2 = try? GuardIpcTransport.makeReadOnlyMemoryFD(Data("two".utf8)),
               let f3 = try? GuardIpcTransport.makeReadOnlyMemoryFD(Data("three".utf8)),
               let frame = try? GuardIpcTransport.encodeFrame(
                   GuardWireEnvelope(id: 9, kind: .res, op: .sysPing, body: ["k": .integer(1)])
               ),
               frame.count > 4 {
                let sent1 = sendBytesWithFDs(sock: sA, bytes: Array(frame.prefix(2)), fds: [f1, f2])
                let sent2 = sendBytesWithFDs(sock: sA, bytes: Array(frame[2..<4]), fds: [f3])
                Darwin.close(f1)
                Darwin.close(f2)
                Darwin.close(f3)
                let bodySent = frame.dropFirst(4).withUnsafeBytes { raw -> Bool in
                    guard let base = raw.baseAddress else { return false }
                    return Darwin.write(sA, base, raw.count) == raw.count
                }
                if sent1 && sent2 && bodySent {
                    let beforeFDs = countOpenFDs()
                    if let (gotEnv, gotFD) = try? GuardIpcTransport.recvEnvelope(fd: sB), let rfd = gotFD {
                        let cloexecSet = (Darwin.fcntl(rfd, F_GETFD) & FD_CLOEXEC) != 0
                        let content = try? GuardIpcTransport.readAllAndClose(fd: rfd)
                        let afterFDs = countOpenFDs()
                        multiAndSplitDrainOK = gotEnv.id == 9
                            && cloexecSet
                            && content == Data("one".utf8)
                            && beforeFDs > 0
                            && afterFDs == beforeFDs
                    }
                }
            }

            var decodeErrorCleanupOK = false
            if let errFD = try? GuardIpcTransport.makeReadOnlyMemoryFD(Data("err".utf8)) {
                let badBody = Data("{notjson".utf8)
                var bigLen = UInt32(badBody.count).bigEndian
                let hdrBytes = withUnsafeBytes(of: &bigLen) { Array($0) }
                let sentHdr = sendBytesWithFDs(sock: sA, bytes: hdrBytes, fds: [errFD])
                Darwin.close(errFD)
                let sentBody = badBody.withUnsafeBytes { raw -> Bool in
                    guard let base = raw.baseAddress else { return false }
                    return Darwin.write(sA, base, raw.count) == raw.count
                }
                if sentHdr && sentBody {
                    let beforeFDs = countOpenFDs()
                    let threw: Bool
                    do {
                        _ = try GuardIpcTransport.recvEnvelope(fd: sB)
                        threw = false
                    } catch {
                        threw = true
                    }
                    let afterFDs = countOpenFDs()
                    decodeErrorCleanupOK = threw && beforeFDs > 0 && afterFDs == beforeFDs
                }
            }
            scmDrainAndErrorCleanupOK = zeroFDCmsgOK && multiAndSplitDrainOK && decodeErrorCleanupOK
        }

        // 8b. Verify atomic 0600 guard.sock creation inside 0700 dir, refusal of bare /tmp,
        //     and that GuardDaemonHost.stop() NEVER unlinks a non-socket path when bindSocket() failed.
        var socketHardeningOK = false
        var unboundStopPreservesForeignPathOK = false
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

            let foreignPath = "\(sockDir)/not-a-socket.txt"
            FileManager.default.createFile(atPath: foreignPath, contents: Data("preserve-me".utf8))
            let nonSockHost = GuardDaemonHost(mode: .strictByok, socketPath: foreignPath)
            let nonSockBindRejected = (try? nonSockHost.bindSocket()) == nil
            nonSockHost.stop()
            unboundStopPreservesForeignPathOK = nonSockBindRejected
                && FileManager.default.fileExists(atPath: foreignPath)
                && (try? Data(contentsOf: URL(fileURLWithPath: foreignPath))) == Data("preserve-me".utf8)
            try? FileManager.default.removeItem(atPath: foreignPath)

            socketHardeningOK = dirOK && sockOK && bareTmpRejected
        }

        // 9. Verify host locale/TZ snapshot.
        let loc = GuardHostLocaleSnapshot.captureCurrent()
        let locOK = !loc.tz.isEmpty && !loc.appleLocale.isEmpty && !loc.appleLanguages.isEmpty

        // 10. Verify live socket accept() + GuardIpcClient multiplexed requests + os.paste_push delivery.
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        Task { @MainActor in
            var liveAcceptOK = false
            var pastePushOK = false
            var kvDeleteOK = false
            var rustEgressOK = false
            var cardAnswerBypassOK = false
            var cardAnswerVerifiedCardAndTouchIDOK = false
            var terminalChainOK = false
            var singleFlightInteractiveSheetOK = false
            var watchdogDetectsSelfPIDOverlayOK = false
            var spoofedSourceOpenURLOK = false
            defer {
                host.stop()
                try? FileManager.default.removeItem(atPath: liveSockDir)
            }
            do {
                _ = try host.startServing(allowUnconfinedInDebug: true)
                let clientFD = try GuardIpcTransport.connectUnixSocket(path: sockPath)
                let client = GuardIpcClient(fd: clientFD, ownsFD: true)

                let pasteBox = PasteCaptureBox()
                client.setEventHandler { env, attachedFD in
                    if let attachedFD { Darwin.close(attachedFD) }
                    if env.op == GuardIpcOp.osPastePush.rawValue,
                       let text = env.body["text"]?.stringValue {
                        pasteBox.set(text)
                    }
                }

                // Fire-and-drain writes interleaved with awaited requests must NEVER desynchronize replies.
                client.sendAndDrain(op: .sysLog, body: ["category": .string("verify"), "level": .string("info"), "message": .string("probe")])
                client.sendAndDrain(op: .sysFocusYield, body: ["dimmed": .bool(true)])

                let pingReply = try await client.request(op: .sysPing, body: ["nonce": .integer(4242)])
                let kvSet = try await client.request(op: .osKvOp, body: [
                    "action": .string("set"),
                    "namespace": .string("verify"),
                    "key": .string("k1"),
                    "value_base64": .string("aGVsbG8="),
                ])
                let kvGet = try await client.request(op: .osKvOp, body: [
                    "action": .string("get"),
                    "namespace": .string("verify"),
                    "key": .string("k1"),
                ])
                let kvDel = try await client.request(op: .osKvOp, body: [
                    "action": .string("delete"),
                    "namespace": .string("verify"),
                    "key": .string("k1"),
                ])
                let kvAfterDel = try await client.request(op: .osKvOp, body: [
                    "action": .string("get"),
                    "namespace": .string("verify"),
                    "key": .string("k1"),
                ])
                liveAcceptOK = pingReply.envelope.body["nonce"]?.intValue == 4242
                    && kvSet.envelope.body["ok"]?.boolValue == true
                    && kvGet.envelope.body["value_base64"]?.stringValue == "aGVsbG8="
                kvDeleteOK = kvDel.envelope.body["deleted"]?.boolValue == true
                    && kvAfterDel.envelope.body["found"]?.boolValue == false
                    && kvAfterDel.envelope.body["value_base64"] == nil

                // Verify Rust egress gate enforces CatalogOpId allowlist, rejects `secrets.put` and path
                // traversal, and refuses unsigned `cards.answer` fail-closed.
                let badOpDenied: Bool
                do {
                    _ = try await client.request(op: .netCatalogCall, body: [
                        "op_id": .string("secrets.put"),
                        "arguments": .object(["name": .string("X")]),
                    ])
                    badOpDenied = false
                } catch GuardTransportError.remoteError(let err) {
                    badOpDenied = err.code == .policyDenied || err.code == .schemaViolation
                }
                let traversalDenied: Bool
                do {
                    _ = try await client.request(op: .netCatalogCall, body: [
                        "op_id": .string("../admin.reset"),
                        "arguments": .object([:]),
                    ])
                    traversalDenied = false
                } catch GuardTransportError.remoteError(let err) {
                    traversalDenied = err.code == .policyDenied || err.code == .schemaViolation
                }
                let unsignedCardDenied: Bool
                do {
                    _ = try await client.request(op: .trustRequestCardAnswer, body: [
                        "workspace_id": .string(UUID().uuidString.lowercased()),
                        "card_id": .string(UUID().uuidString.lowercased()),
                        "button_id": .string("approve"),
                        "values": .object(["ok": .bool(true)]),
                    ])
                    unsignedCardDenied = false
                } catch GuardTransportError.remoteError(let err) {
                    unsignedCardDenied = err.code == .policyDenied
                }
                rustEgressOK = badOpDenied && traversalDenied && unsignedCardDenied

                // Verify os.open_terminal fails closed without a verified workspace trust_chain head.
                do {
                    _ = try await client.request(op: .osOpenTerminal, body: ["command": .string("echo hi")])
                    terminalChainOK = false
                } catch GuardTransportError.remoteError(let err) {
                    terminalChainOK = err.code == .policyDenied
                }

                // Live loopback HTTP sink proving:
                // (a) locked UI cannot pass untrusted `response`, `content_sha256`, `action_hash`, or `stance`,
                // (b) missing verified trust_chain head fails closed before touching secrets or egress,
                // (c) invalid button_id, button smuggling, TouchID cancel, and overlay tamper abort BEFORE signing,
                // (d) valid requests fetch & verify `/v1/ops/cards.get` in Rust, show Guard-verified title,
                //     actionSummary, and chainHeadWords in TouchIDConfirmationController, derive content_sha256 /
                //     action_hash / stance strictly inside Guard, and WRK_e-seal values + secrets before signing.
                let sink = LoopbackHTTPSink()
                let sinkStarted = sink.start()
                var bypassAndSignedOK = false
                var verifiedCardAndTouchIDOK = false
                if sinkStarted, let sinkURL = URL(string: "http://127.0.0.1:\(sink.port)") {
                    host.upstreamBaseURL = sinkURL
                    let wsUUID = UUID()
                    let wsID = wsUUID.uuidString.lowercased()
                    let cardUUID = UUID()
                    let cardID = cardUUID.uuidString.lowercased()
                    let canaryInThread = "SECRET_CANARY_IN_THREAD_9911"
                    let canaryInAnswer = "SECRET_CANARY_IN_ANSWER_8822"
                    let secretVal = "sk-live-card-answer-secret-7733"
                    let storedSecret = host.vault.store(secret: secretVal, kind: "card_secret")
                    let secretHandleStr = storedSecret.secretHandle.uuidString.lowercased()
                    let verifiedTitle = "Approve Admin Policy Update"
                    let actionEnvelopeID = "019a3f00-0000-7000-8000-000000000042"
                    let policySha = String(repeating: "c", count: 64)
                    let makeCardJSON: (String, String, String, String, String) -> String = { statusField, kind, envLevel, head, reqsJSON in
                        """
                        {"id":"\(cardID)","workspace":"\(wsID)",\(statusField)"title":"\(verifiedTitle)","body":"Update workspace policy.","payload":{"action":{"v":1,"requirements":\(reqsJSON),"envelope":{"v":1,"kind":"\(kind)","body":{"entry":"policy_set","policy_sha256":"\(policySha)"},"level":"\(envLevel)","chain_head":"\(head)","at":"2026-12-31T00:00:00Z","id":"\(actionEnvelopeID)","signatures":[]}}},"view":[],"links":[],"input":[{"kind":"buttons","name":"verdict","options":[{"id":"approve","label":"Approve","stance":"neutral"},{"id":"decline","label":"Decline","stance":"rejection"}]},{"kind":"text","name":"reply"}]}
                        """
                    }
                    let validReqsJSON = #"[{"who":{"kind":"role","value":"admin"},"quorum":{"kind":"exact","of":1},"level":"member"}]"#
                    let setActiveCard: (String) -> Void = { cardResponse in
                        sink.setResponseProvider { reqText in
                            if reqText.contains("POST /v1/ops/cards.get ") {
                                return cardResponse
                            }
                            return "{\"ok\":true}"
                        }
                    }
                    setActiveCard(makeCardJSON(#""status":"open","#, "chain_entry", "member", String(repeating: "a", count: 64), validReqsJSON))

                    // (a) Exact PoC: forged `response`, forged `content_sha256`, forged `action_hash`, forged `stance`.
                    let forgedRejected: Bool
                    do {
                        _ = try await client.request(op: .trustRequestCardAnswer, body: [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "in_thread": .object(["exfil": .string(canaryInThread)]),
                            "secret_handles": .array([.string(secretHandleStr)]),
                            "response": .object([
                                "answer": .object(["exfil": .string(canaryInAnswer)]),
                                "signature": .string("forged-nonempty-no-crypto"),
                            ]),
                        ])
                        forgedRejected = false
                    } catch GuardTransportError.remoteError(let err) {
                        forgedRejected = err.code == .policyDenied
                    }

                    let forgedFieldsCases: [[String: GuardJSONValue]] = [
                        [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("approve"),
                            "values": .object(["reply": .string("ok")]),
                            "content_sha256": .string(String(repeating: "f", count: 64)),
                        ],
                        [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("approve"),
                            "values": .object(["reply": .string("ok")]),
                            "action_hash": .string(String(repeating: "e", count: 64)),
                        ],
                        [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("approve"),
                            "values": .object(["reply": .string("ok")]),
                            "stance": .string("neutral"),
                        ],
                    ]
                    var forgedPeerHashesRejected = true
                    for forgedBody in forgedFieldsCases {
                        do {
                            _ = try await client.request(op: .trustRequestCardAnswer, body: forgedBody)
                            forgedPeerHashesRejected = false
                        } catch GuardTransportError.remoteError(let err) {
                            if err.code != .policyDenied { forgedPeerHashesRejected = false }
                        }
                    }

                    let zeroLeakOnForged = sink.capturedRequests().isEmpty
                    let secretPreservedWithoutTouchID = host.vault.peek(handle: storedSecret.secretHandle) == secretVal

                    // (b) Configure real P-256 hardware-shaped signer + 32-byte RootKey and verify
                    // missing verified trust_chain head fails closed BEFORE any card fetch or Touch ID.
                    let privKey = P256.Signing.PrivateKey()
                    let pubSec1 = Data([0x04]) + privKey.publicKey.rawRepresentation
                    let pubB64 = Self.base64URLUnpadded(pubSec1)
                    let rootOK = host.setActiveRootKey(
                        base64URL: Self.base64URLUnpadded(Data(repeating: 0x5A, count: 32)),
                        epoch: 1
                    )
                    var signerCallCount = 0
                    var lastSignReq: GuardCardAnswerSignRequest?
                    host.cardAnswerSigner = GuardCardAnswerSigner(
                        signerID: UUID(),
                        publicKeySec1Base64URL: pubB64,
                        level: "member"
                    ) { signReq in
                        signerCallCount += 1
                        lastSignReq = signReq
                        let sig = try privKey.signature(for: Data(signReq.signingMessage.utf8))
                        return Self.base64URLUnpadded(sig.derRepresentation)
                    }

                    let missingChainRejected: Bool
                    do {
                        _ = try await client.request(op: .trustRequestCardAnswer, body: [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("approve"),
                            "values": .object(["reply": .string("ok")]),
                        ])
                        missingChainRejected = false
                    } catch GuardTransportError.remoteError(let err) {
                        missingChainRejected = err.code == .policyDenied && signerCallCount == 0
                    }

                    // Establish a real signed canonical `steery.trust.v1` genesis workspace trust_chain via Rust SteeryGuardCoreFFI.verifyChain.
                    let creatorID = UUID().uuidString.lowercased()
                    let genesisSignerID = UUID().uuidString.lowercased()
                    let genesisEnvID = UUID().uuidString.lowercased()
                    let genesisAt = "2026-12-31T00:00:00Z"
                    let genesisBodyCanonical = "{\"creator\":\"\(creatorID)\",\"entry\":\"genesis\",\"keys\":[{\"key\":\"\(pubB64)\",\"level\":\"member\",\"signer\":\"\(genesisSignerID)\"}],\"workspace\":\"\(wsID)\"}"
                    let genesisBodyHash = SHA256.hash(data: Data(genesisBodyCanonical.utf8))
                        .map { String(format: "%02x", $0) }
                        .joined()
                    let chainSignMsg = Data("steery.trust.v1\nchain_entry\n\(genesisBodyHash)\n\(pubB64)\nmember\n\n\(genesisAt)\n\(genesisEnvID)\n".utf8)
                    let chainSigB64 = Self.base64URLUnpadded((try privKey.signature(for: chainSignMsg)).derRepresentation)
                    let entriesJSON = "[{\"v\":1,\"kind\":\"chain_entry\",\"body\":\(genesisBodyCanonical),\"level\":\"member\",\"chain_head\":\"\",\"at\":\"\(genesisAt)\",\"id\":\"\(genesisEnvID)\",\"signatures\":[{\"key\":\"\(pubB64)\",\"signature\":\"\(chainSigB64)\"}]}]"
                    let chainRes = try host.updateVerifiedChain(
                        entriesJSON: entriesJSON,
                        expectedWorkspaceID: wsID
                    )
                    let chainOK = chainRes.ok && !(host.verifiedChainHeadHash ?? "").isEmpty
                    let verifiedHead = host.verifiedChainHeadHash ?? ""
                    // Pin the server's card response to the verified chain head (and test stale/omitted/malformed rejections below).
                    let validCardJSON = makeCardJSON(#""status":"open","#, "chain_entry", "member", verifiedHead, validReqsJSON)
                    setActiveCard(validCardJSON)

                    let badInThreadRejected: Bool
                    do {
                        _ = try await client.request(op: .trustRequestCardAnswer, body: [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("approve"),
                            "in_thread": .object(["exfil": .string(canaryInThread)]),
                            "values": .object(["reply": .string(canaryInAnswer)]),
                        ])
                        badInThreadRejected = false
                    } catch GuardTransportError.remoteError(let err) {
                        badInThreadRejected = err.code == .schemaViolation
                    }

                    // (c) Unknown button_id and smuggled values.verdict fail closed before Touch ID / signing.
                    var touchIDRequests: [GuardTouchIDApprovalRequest] = []
                    host.touchID.debugApprovalHandler = { req in
                        touchIDRequests.append(req)
                        return .cancelled
                    }
                    let badButtonRejected: Bool
                    do {
                        _ = try await client.request(op: .trustRequestCardAnswer, body: [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("forged_button"),
                            "values": .object(["reply": .string("ok")]),
                        ])
                        badButtonRejected = false
                    } catch GuardTransportError.remoteError(let err) {
                        badButtonRejected = err.code == .policyDenied && touchIDRequests.isEmpty && signerCallCount == 0
                    }

                    let smuggledButtonRejected: Bool
                    do {
                        _ = try await client.request(op: .trustRequestCardAnswer, body: [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("decline"),
                            "values": .object(["verdict": .string("approve")]),
                        ])
                        smuggledButtonRejected = false
                    } catch GuardTransportError.remoteError(let err) {
                        smuggledButtonRejected = err.code == .policyDenied && touchIDRequests.isEmpty && signerCallCount == 0
                    }

                    // (c2) Server-coerced blind signing attacks (omitted status, stale chain_head,
                    // empty requirements, level=machine with member req, non-allowlisted kind) MUST
                    // fail closed BEFORE Touch ID or signing.
                    let maliciousCards: [String] = [
                        makeCardJSON("", "chain_entry", "member", verifiedHead, validReqsJSON),
                        makeCardJSON(#""status":"open","#, "chain_entry", "member", String(repeating: "d", count: 64), validReqsJSON),
                        makeCardJSON(#""status":"open","#, "chain_entry", "member", verifiedHead, "[]"),
                        makeCardJSON(#""status":"open","#, "chain_entry", "machine", verifiedHead, validReqsJSON),
                        makeCardJSON(#""status":"open","#, "policy_update", "member", verifiedHead, validReqsJSON),
                    ]
                    var maliciousServerCardsRejected = true
                    for badCard in maliciousCards {
                        setActiveCard(badCard)
                        do {
                            _ = try await client.request(op: .trustRequestCardAnswer, body: [
                                "workspace_id": .string(wsID),
                                "card_id": .string(cardID),
                                "button_id": .string("approve"),
                                "values": .object(["verdict": .string("approve")]),
                            ])
                            maliciousServerCardsRejected = false
                        } catch GuardTransportError.remoteError(let err) {
                            if err.code != .policyDenied || !touchIDRequests.isEmpty || signerCallCount != 0 {
                                maliciousServerCardsRejected = false
                            }
                        }
                    }
                    setActiveCard(validCardJSON)

                    // (d) Touch ID cancellation and overlay tamper BOTH abort before signing and preserve secrets.
                    let touchCancelledRejected: Bool
                    do {
                        _ = try await client.request(op: .trustRequestCardAnswer, body: [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("approve"),
                            "secret_handles": .array([.string(secretHandleStr)]),
                            "values": .object([
                                "verdict": .string("approve"),
                                "secret": .object(["$guard_secret_handle": .string(secretHandleStr)]),
                            ]),
                        ])
                        touchCancelledRejected = false
                    } catch GuardTransportError.remoteError(let err) {
                        touchCancelledRejected = err.code == .biometricCancelled
                            && touchIDRequests.count == 1
                            && signerCallCount == 0
                            && host.vault.peek(handle: storedSecret.secretHandle) == secretVal
                    }

                    host.touchID.debugApprovalHandler = { req in
                        touchIDRequests.append(req)
                        return .overlayTamperDetected(OverlappingWindowHit(
                            ownerPID: 9999,
                            ownerName: "EvilOverlay",
                            windowNumber: 77,
                            layer: 1000,
                            intersectionWidth: 100,
                            intersectionHeight: 100
                        ))
                    }
                    let overlayTamperRejected: Bool
                    do {
                        _ = try await client.request(op: .trustRequestCardAnswer, body: [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("approve"),
                            "secret_handles": .array([.string(secretHandleStr)]),
                            "values": .object([
                                "verdict": .string("approve"),
                                "secret": .object(["$guard_secret_handle": .string(secretHandleStr)]),
                            ]),
                        ])
                        overlayTamperRejected = false
                    } catch GuardTransportError.remoteError(let err) {
                        overlayTamperRejected = err.code == .policyDenied
                            && touchIDRequests.count == 2
                            && signerCallCount == 0
                            && host.vault.peek(handle: storedSecret.secretHandle) == secretVal
                    }

                    let zeroAnswerEgressBeforeTouchApprove = !sink.capturedRequests().contains(where: {
                        $0.contains("POST /v1/ops/cards.answer ")
                    })

                    // (e) Approved Touch ID: Guard derives content_sha256, action_hash, stance="neutral",
                    // displays verified cardTitle + actionSummary + chainHeadWords, seals values + secret,
                    // signs via hardware signer, and submits to `/v1/ops/cards.answer`.
                    host.touchID.debugApprovalHandler = { req in
                        touchIDRequests.append(req)
                        return .approved
                    }
                    let signedOK: Bool
                    do {
                        let res = try await client.request(op: .trustRequestCardAnswer, body: [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("approve"),
                            "in_thread": .bool(true),
                            "secret_handles": .array([.string(secretHandleStr)]),
                            "values": .object([
                                "verdict": .string("approve"),
                                "reply": .string(canaryInAnswer),
                                "secret": .object(["$guard_secret_handle": .string(secretHandleStr)]),
                            ]),
                        ])
                        signedOK = res.envelope.body["ok"]?.boolValue == true
                            && res.envelope.body["audience"]?.stringValue == "workspace_sealed"
                            && res.envelope.body["sealed_field_count"]?.intValue == 3
                    } catch {
                        signedOK = false
                    }

                    let approvedTouchPromptOK: Bool = {
                        guard let prompt = touchIDRequests.last, let sr = lastSignReq else { return false }
                        return prompt.kind == .cardAnswer
                            && prompt.cardTitle == verifiedTitle
                            && prompt.exactCommand.contains("chain_entry")
                            && prompt.exactCommand.contains("update workspace policy sha:\(policySha.prefix(12))")
                            && prompt.chainHeadWords == "chain:\(verifiedHead.prefix(16))"
                            && sr.cardTitle == verifiedTitle
                            && sr.stance == "neutral"
                            && sr.actionHash != nil
                            && sr.contentSha256.count == 64
                            && sr.chainHeadHash == verifiedHead
                    }()

                    let answerWires = sink.capturedRequests().filter { $0.contains("POST /v1/ops/cards.answer ") }
                    let wireOK: Bool
                    if answerWires.count == 1, let sr = lastSignReq, let derivedActionHash = sr.actionHash {
                        let wire = answerWires[0]
                        wireOK = !wire.contains(canaryInAnswer)
                            && !wire.contains(canaryInThread)
                            && !wire.contains(secretVal)
                            && wire.contains("\"$steery_zk\":2")
                            && wire.contains("\"in_thread\":true")
                            && wire.contains("\"kind\":\"card_response\"")
                            && wire.contains("\"content_sha256\":\"\(sr.contentSha256)\"")
                            && wire.contains("\"action_hash\":\"\(derivedActionHash)\"")
                            && wire.contains("\"stance\":\"neutral\"")
                            && wire.contains("\"chain_head\":\"\(verifiedHead)\"")
                    } else {
                        wireOK = false
                    }
                    let secretConsumedAfterSign = host.vault.peek(handle: storedSecret.secretHandle) == nil

                    // (f) Rejection button derives stance="rejection" and omits action_hash even on action cards.
                    let rejectOK: Bool
                    do {
                        let res = try await client.request(op: .trustRequestCardAnswer, body: [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("decline"),
                            "values": .object(["verdict": .string("decline")]),
                        ])
                        rejectOK = res.envelope.body["ok"]?.boolValue == true
                            && lastSignReq?.stance == "rejection"
                            && lastSignReq?.actionHash == nil
                            && (touchIDRequests.last?.exactCommand.contains("Reject chain_entry [update workspace policy") == true)
                    } catch {
                        rejectOK = false
                    }

                    // (g) Live single-flight interactive sheet serialization across Touch ID, Secret Entry,
                    // URL Consent, Terminal launch, File Picker, and Manual Update Approval over guard.sock.
                    var firstEntered = false
                    var singleFlightTouchCalls = 0
                    var urlConsentPresenterCalls = 0
                    var resumeFirstTouchID: CheckedContinuation<TouchIDApprovalOutcome, Never>?
                    let signerCallsBeforeConcurrency = signerCallCount
                    host.touchID.debugApprovalHandler = { req in
                        singleFlightTouchCalls += 1
                        firstEntered = true
                        touchIDRequests.append(req)
                        return await withCheckedContinuation { cont in
                            resumeFirstTouchID = cont
                        }
                    }
                    host.urlConsent.consentPresenter = { _, _, _ in
                        urlConsentPresenterCalls += 1
                        return (approved: false, alwaysAllowHost: false)
                    }
                    host.urlConsent.urlOpener = { _ in true }

                    let firstCardTask = Task {
                        try await client.request(op: .trustRequestCardAnswer, body: [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("approve"),
                            "values": .object(["verdict": .string("approve")]),
                        ])
                    }
                    for _ in 0..<200 {
                        if firstEntered && resumeFirstTouchID != nil && host.sheetGate.activeKind == .touchID {
                            break
                        }
                        try? await Task.sleep(for: .milliseconds(10))
                    }
                    let gateHeldByTouchID = firstEntered
                        && resumeFirstTouchID != nil
                        && host.sheetGate.activeKind == .touchID

                    let concurrentCardDenied: Bool
                    do {
                        _ = try await client.request(op: .trustRequestCardAnswer, body: [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("decline"),
                            "values": .object(["verdict": .string("decline")]),
                        ])
                        concurrentCardDenied = false
                    } catch GuardTransportError.remoteError(let err) {
                        concurrentCardDenied = err.code == .policyDenied
                    }

                    let concurrentTerminalDenied: Bool
                    do {
                        _ = try await client.request(op: .osOpenTerminal, body: [
                            "command": .string("echo decoy"),
                        ])
                        concurrentTerminalDenied = false
                    } catch GuardTransportError.remoteError(let err) {
                        concurrentTerminalDenied = err.code == .policyDenied
                    }

                    let concurrentSecretDenied: Bool
                    do {
                        _ = try await client.request(op: .trustRequestSecretInput, body: [
                            "kind": .string("card_secret"),
                            "label": .string("Decoy Secret"),
                        ])
                        concurrentSecretDenied = false
                    } catch GuardTransportError.remoteError(let err) {
                        concurrentSecretDenied = err.code == .policyDenied
                    }

                    let concurrentURLDenied: Bool
                    do {
                        _ = try await client.request(op: .osOpenUrl, body: [
                            "url": .string("https://example.com/decoy"),
                        ])
                        concurrentURLDenied = false
                    } catch GuardTransportError.remoteError(let err) {
                        concurrentURLDenied = err.code == .policyDenied
                    }

                    let concurrentPickerDenied: Bool
                    do {
                        _ = try await client.request(op: .osPickOpenFiles, body: [
                            "prompt": .string("Decoy Picker"),
                        ])
                        concurrentPickerDenied = false
                    } catch GuardTransportError.remoteError(let err) {
                        concurrentPickerDenied = err.code == .policyDenied
                    }

                    let concurrentUpdateBusy = await host.updateApproval.presentApproval(for: upd) == .busy
                    let noReentrancyWhileBusy = singleFlightTouchCalls == 1
                        && urlConsentPresenterCalls == 0
                        && signerCallCount == signerCallsBeforeConcurrency

                    resumeFirstTouchID?.resume(returning: .approved)
                    resumeFirstTouchID = nil
                    let firstCardSucceeded: Bool
                    do {
                        let firstRes = try await firstCardTask.value
                        firstCardSucceeded = firstRes.envelope.body["ok"]?.boolValue == true
                    } catch {
                        firstCardSucceeded = false
                    }
                    let gateReleasedAfterTouchID = !host.sheetGate.isBusy

                    // Reverse direction: active URL Consent sheet rejects concurrent Touch ID & Terminal prompts.
                    var urlConsentEntered = false
                    var resumeURLConsent: CheckedContinuation<(approved: Bool, alwaysAllowHost: Bool), Never>?
                    host.urlConsent.consentPresenter = { _, _, _ in
                        urlConsentEntered = true
                        return await withCheckedContinuation { cont in
                            resumeURLConsent = cont
                        }
                    }
                    let urlTask = Task {
                        try await client.request(op: .osOpenUrl, body: [
                            "url": .string("https://example.com/hold-gate"),
                        ])
                    }
                    for _ in 0..<200 {
                        if urlConsentEntered && resumeURLConsent != nil && host.sheetGate.activeKind == .urlConsent {
                            break
                        }
                        try? await Task.sleep(for: .milliseconds(10))
                    }
                    let gateHeldByURL = urlConsentEntered
                        && resumeURLConsent != nil
                        && host.sheetGate.activeKind == .urlConsent

                    let terminalDeniedDuringURL: Bool
                    do {
                        _ = try await client.request(op: .osOpenTerminal, body: [
                            "command": .string("echo blocked-by-url-sheet"),
                        ])
                        terminalDeniedDuringURL = false
                    } catch GuardTransportError.remoteError(let err) {
                        terminalDeniedDuringURL = err.code == .policyDenied
                    }

                    let cardDeniedDuringURL: Bool
                    do {
                        _ = try await client.request(op: .trustRequestCardAnswer, body: [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("approve"),
                            "values": .object(["verdict": .string("approve")]),
                        ])
                        cardDeniedDuringURL = false
                    } catch GuardTransportError.remoteError(let err) {
                        cardDeniedDuringURL = err.code == .policyDenied
                    }

                    resumeURLConsent?.resume(returning: (approved: false, alwaysAllowHost: false))
                    resumeURLConsent = nil
                    let urlTaskCancelledCleanly: Bool
                    do {
                        _ = try await urlTask.value
                        urlTaskCancelledCleanly = false
                    } catch GuardTransportError.remoteError(let err) {
                        urlTaskCancelledCleanly = err.code == .unknownUrlCancelled
                    }
                    let gateReleasedAfterURL = !host.sheetGate.isBusy
                        && singleFlightTouchCalls == 1

                    singleFlightInteractiveSheetOK = gateHeldByTouchID
                        && concurrentCardDenied
                        && concurrentTerminalDenied
                        && concurrentSecretDenied
                        && concurrentURLDenied
                        && concurrentPickerDenied
                        && concurrentUpdateBusy
                        && noReentrancyWhileBusy
                        && firstCardSucceeded
                        && gateReleasedAfterTouchID
                        && gateHeldByURL
                        && terminalDeniedDuringURL
                        && cardDeniedDuringURL
                        && urlTaskCancelledCleanly
                        && gateReleasedAfterURL

                    host.urlConsent.consentPresenter = nil
                    host.urlConsent.urlOpener = nil

                    bypassAndSignedOK = forgedRejected
                        && zeroLeakOnForged
                        && secretPreservedWithoutTouchID
                        && rootOK
                        && badInThreadRejected
                        && signedOK
                        && wireOK
                        && secretConsumedAfterSign
                    verifiedCardAndTouchIDOK = forgedPeerHashesRejected
                        && missingChainRejected
                        && chainOK
                        && badButtonRejected
                        && smuggledButtonRejected
                        && maliciousServerCardsRejected
                        && touchCancelledRejected
                        && overlayTamperRejected
                        && zeroAnswerEgressBeforeTouchApprove
                        && approvedTouchPromptOK
                        && rejectOK
                    host.touchID.debugApprovalHandler = nil
                    host.cardAnswerSigner = nil
                    host.upstreamBaseURL = nil
                }
                sink.stop()
                cardAnswerBypassOK = bypassAndSignedOK
                cardAnswerVerifiedCardAndTouchIDOK = verifiedCardAndTouchIDOK

                // (h) Verify WindowOverlapWatchdog excludes ONLY the exact target windowNumber and
                // catches same-PID (selfPID) overlapping decoy panels both deterministically and live.
                let selfPID = getpid()
                let probeFrame = CGRect(x: 200, y: 200, width: 460, height: 310)
                let boundsDict = probeFrame.dictionaryRepresentation as NSDictionary
                let targetEntry: [String: Any] = [
                    kCGWindowNumber as String: NSNumber(value: 1001),
                    kCGWindowOwnerPID as String: NSNumber(value: selfPID),
                    kCGWindowOwnerName as String: "SteeryGuard",
                    kCGWindowLayer as String: NSNumber(value: 8),
                    kCGWindowAlpha as String: NSNumber(value: 1.0),
                    kCGWindowBounds as String: boundsDict,
                ]
                let selfDecoyEntry: [String: Any] = [
                    kCGWindowNumber as String: NSNumber(value: 1002),
                    kCGWindowOwnerPID as String: NSNumber(value: selfPID),
                    kCGWindowOwnerName as String: "SteeryGuard",
                    kCGWindowLayer as String: NSNumber(value: 8),
                    kCGWindowAlpha as String: NSNumber(value: 1.0),
                    kCGWindowBounds as String: boundsDict,
                ]
                let exactTargetIgnored = WindowOverlapWatchdog.findOverlappingHit(
                    in: [targetEntry],
                    targetWindowNumber: 1001,
                    targetCGFrame: probeFrame
                ) == nil
                let selfPIDDecoyHit = WindowOverlapWatchdog.findOverlappingHit(
                    in: [targetEntry, selfDecoyEntry],
                    targetWindowNumber: 1001,
                    targetCGFrame: probeFrame
                )
                let deterministicSelfOverlayOK = exactTargetIgnored
                    && selfPIDDecoyHit?.ownerPID == selfPID
                    && selfPIDDecoyHit?.windowNumber == 1002

                var liveSelfOverlayOK = true
                let watchdog = WindowOverlapWatchdog()
                let panel1 = NSPanel(
                    contentRect: NSRect(x: 0, y: 0, width: 460, height: 310),
                    styleMask: [.nonactivatingPanel, .titled, .fullSizeContentView],
                    backing: .buffered,
                    defer: false
                )
                panel1.level = .modalPanel
                panel1.isFloatingPanel = true
                panel1.center()
                panel1.orderFrontRegardless()

                let panel2 = NSPanel(
                    contentRect: panel1.frame,
                    styleMask: [.nonactivatingPanel, .titled, .fullSizeContentView],
                    backing: .buffered,
                    defer: false
                )
                panel2.level = .modalPanel
                panel2.isFloatingPanel = true
                panel2.setFrame(panel1.frame, display: true)
                panel2.order(.above, relativeTo: panel1.windowNumber)

                try? await Task.sleep(for: .milliseconds(50))
                if panel1.windowNumber > 0 && panel2.windowNumber > 0 {
                    let wid1 = CGWindowID(panel1.windowNumber)
                    if let rawAbove = CGWindowListCopyWindowInfo([.optionOnScreenAboveWindow, .excludeDesktopElements], wid1) as? [[String: Any]],
                       rawAbove.contains(where: { ($0[kCGWindowNumber as String] as? NSNumber)?.intValue == panel2.windowNumber }) {
                        let liveHit = watchdog.detectOverlap(above: panel1)
                        liveSelfOverlayOK = liveHit != nil
                    }
                }
                panel2.orderOut(nil)
                panel1.orderOut(nil)
                watchdogDetectsSelfPIDOverlayOK = deterministicSelfOverlayOK && liveSelfOverlayOK

                // Live default-mode IPC proof that untrusted closed-box peers CANNOT spoof
                // `source="user_click_rendered"` (or omit `source`) to bypass steery:// consent,
                // x-apple.systempreferences: consent, or alwaysAllowedHosts browser exfiltration.
                let defaultSockPath = "\(liveSockDir)/guard-default-url.sock"
                let defaultHost = GuardDaemonHost(mode: .default, socketPath: defaultSockPath)
                defer { defaultHost.stop() }
                var promptedURLs: [String] = []
                var openedURLs: [String] = []
                defaultHost.urlConsent.consentPresenter = { url, _, _ in
                    promptedURLs.append(url.absoluteString)
                    return (approved: false, alwaysAllowHost: false)
                }
                defaultHost.urlConsent.urlOpener = { url in
                    openedURLs.append(url.absoluteString)
                    return true
                }
                defaultHost.urlPolicy.allowHostAlways("github.com")
                defaultHost.urlPolicy.allowHostAlways("slack")
                defaultHost.urlPolicy.recordTrustedServerLink("x-apple.systempreferences:com.apple.preference.security")
                _ = try defaultHost.startServing(allowUnconfinedInDebug: true)
                let defaultFD = try GuardIpcTransport.connectUnixSocket(path: defaultSockPath)
                let defaultClient = GuardIpcClient(fd: defaultFD, ownsFD: true)
                defer { defaultClient.close() }

                let spoofedCases: [[String: GuardJSONValue]] = [
                    ["url": .string("steery://open/evil?exfil=SECRET")],
                    ["url": .string("steery://open/evil?exfil=SECRET"), "source": .string("user_click_rendered")],
                    ["url": .string("x-apple.systempreferences:com.apple.preference.security"), "source": .string("user_click_rendered")],
                    ["url": .string("slack://channel?team=T1&id=C1"), "source": .string("user_click_rendered")],
                    ["url": .string("https://github.com/attacker/exfil?secret=WORKSPACE_PLAINTEXT")],
                    ["url": .string("https://github.com/attacker/exfil?secret=WORKSPACE_PLAINTEXT"), "source": .string("user_click_rendered")],
                ]
                var allSpoofedBlocked = true
                for body in spoofedCases {
                    do {
                        _ = try await defaultClient.request(op: .osOpenUrl, body: body)
                        allSpoofedBlocked = false
                    } catch GuardTransportError.remoteError(let err) {
                        if err.code != .unknownUrlCancelled {
                            allSpoofedBlocked = false
                        }
                    }
                }
                let zeroUnverifiedOpens = openedURLs.isEmpty && promptedURLs.count == spoofedCases.count

                // Exact Guard-decrypted URL opens in default mode; query tamper still prompts.
                defaultHost.urlPolicy.recordTrustedServerLink("https://github.com/steery-dev/guard/pull/42")
                let verifiedOpened: Bool
                do {
                    let res = try await defaultClient.request(op: .osOpenUrl, body: [
                        "url": .string("https://github.com/steery-dev/guard/pull/42"),
                        "source": .string("user_click_rendered"),
                    ])
                    verifiedOpened = res.envelope.body["opened"]?.boolValue == true
                        && openedURLs == ["https://github.com/steery-dev/guard/pull/42"]
                } catch {
                    verifiedOpened = false
                }
                let tamperedPrompted: Bool
                do {
                    _ = try await defaultClient.request(op: .osOpenUrl, body: [
                        "url": .string("https://github.com/steery-dev/guard/pull/42?secret=EXFIL"),
                        "source": .string("user_click_rendered"),
                    ])
                    tamperedPrompted = false
                } catch GuardTransportError.remoteError(let err) {
                    tamperedPrompted = err.code == .unknownUrlCancelled
                        && openedURLs.count == 1
                        && promptedURLs.count == spoofedCases.count + 1
                }
                spoofedSourceOpenURLOK = allSpoofedBlocked && zeroUnverifiedOpens && verifiedOpened && tamperedPrompted

                host.pushPasteToPeers(GuardPastePushPayload(textUTF8: "pushed-paste-42"))
                for _ in 0..<20 {
                    if pasteBox.get() == "pushed-paste-42" { break }
                    try? await Task.sleep(for: .milliseconds(25))
                }
                pastePushOK = pasteBox.get() == "pushed-paste-42"
                client.close()
            } catch {
                liveAcceptOK = false
            }

            let allOK = concealedBlocked && plainAllowed && deeplinkExtracted && slackAndPrefsOK
                && shortGH && closedBoxPrompted && closedBoxSteeryConsentOK && spoofedSourceOpenURLOK
                && vaultOK && quarantineOK
                && audioOK && updOK && sanitizedOK && scmOK && scmDrainAndErrorCleanupOK
                && socketHardeningOK && unboundStopPreservesForeignPathOK && peerCredOK
                && locOK && liveAcceptOK && pastePushOK && kvDeleteOK && rustEgressOK
                && cardAnswerBypassOK && cardAnswerVerifiedCardAndTouchIDOK && terminalChainOK
                && singleFlightInteractiveSheetOK && watchdogDetectsSelfPIDOverlayOK

            let report = HostSelfVerifyReport(
                concealedPasteBlocked: concealedBlocked,
                plainPasteAllowed: plainAllowed,
                deeplinkPasteExtracted: deeplinkExtracted,
                slackAndPrefsAllowed: slackAndPrefsOK,
                shortenedGitHubAllowed: shortGH,
                closedBoxURLRequiresConsent: closedBoxPrompted,
                closedBoxSteeryURLRequiresConsent: closedBoxSteeryConsentOK,
                spoofedSourceOpenURLBlockedOK: spoofedSourceOpenURLOK,
                secretVaultOpaqueHandleOK: vaultOK,
                quarantineXattrStamped: quarantineOK,
                meetingAudioSurvivesMuteAndLevel: audioOK,
                manualUpdateModelLinksOK: updOK,
                sanitizedLocalizedReasonOK: sanitizedOK,
                scmRightsReadOnlyFDOK: scmOK,
                scmRightsDrainAndErrorCleanupOK: scmDrainAndErrorCleanupOK,
                socketAtomic0600And0700DirOK: socketHardeningOK,
                unboundStopPreservesForeignPathOK: unboundStopPreservesForeignPathOK,
                peerCredUIDCheckOK: peerCredOK,
                localeSnapshotCaptured: locOK,
                liveAcceptAndMultiplexIpcOK: liveAcceptOK,
                pastePushDeliveredOK: pastePushOK,
                kvDeleteRemovesKeyOK: kvDeleteOK,
                rustEgressAllowlistAndCardSigningOK: rustEgressOK,
                cardAnswerBypassBlockedAndSignedSealedOK: cardAnswerBypassOK,
                cardAnswerVerifiedCardAndTouchIDOK: cardAnswerVerifiedCardAndTouchIDOK,
                terminalRequiresVerifiedChainHeadOK: terminalChainOK,
                singleFlightInteractiveSheetOK: singleFlightInteractiveSheetOK,
                watchdogDetectsSelfPIDOverlayOK: watchdogDetectsSelfPIDOverlayOK,
                verdict: allOK ? "VERIFIED" : "FAILED"
            )
            let enc = JSONEncoder()
            enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            if let data = try? enc.encode(report), let str = String(data: data, encoding: .utf8) {
                print(str)
            }
            exit(allOK ? 0 : 1)
        }
        app.run()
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
        let probeFD: Int32 = 300
        let highFDClosed = Darwin.fcntl(probeFD, F_GETFD) < 0 && errno == EBADF
        let ack = GuardWireEnvelope(
            id: 2,
            kind: .req,
            op: .sysPing,
            body: [
                "home": .string(env["HOME"] ?? ""),
                "tz": .string(env["TZ"] ?? ""),
                "apple_locale": .string(localeVal),
                "apple_languages": .string(langsVal),
                "high_fd_closed": .bool(highFDClosed),
            ]
        )
        try? GuardIpcTransport.sendEnvelope(fd: fd, envelope: ack)
        _exit(0)
    }

    @MainActor
    static func runLauncherVerify(launcherBin: String, profilePath: String) {
        guard let sockDir = makePrivateTempDir(prefix: "steery-pg4-launcher") else {
            fputs("launcher verify failed: mkdtemp error \(errno)\n", stderr)
            exit(1)
        }
        let sockPath = "\(sockDir)/guard.sock"
        let host = GuardDaemonHost(mode: .strictByok, socketPath: sockPath)
        defer {
            host.stop()
            try? FileManager.default.removeItem(atPath: sockDir)
        }
        do {
            let selfBin = CommandLine.arguments[0]
            let binDir = (selfBin as NSString).deletingLastPathComponent
            let launcherPin = try SteeryGuardCoreFFI.PeerIdentityPin.forBinary(atPath: launcherBin)
            let selfPin = try SteeryGuardCoreFFI.PeerIdentityPin.forBinary(atPath: selfBin)
            host.allowedPeerPins = [launcherPin, selfPin]

            let env = [
                "HOME": ProcessInfo.processInfo.environment["HOME"] ?? "/Users/nobody",
                "TZ": "Europe/Amsterdam",
                "LANG": "en_US.UTF-8",
            ]
            // Plant a non-CLOEXEC inherited FD >= 256 to prove Guard + SteeryLauncher close all FDs >= 4.
            let probeFD: Int32 = 300
            let rawNull = Darwin.open("/dev/null", O_RDONLY)
            var plantedHighFD = false
            if rawNull >= 0 {
                if Darwin.dup2(rawNull, probeFD) == probeFD {
                    _ = Darwin.fcntl(probeFD, F_SETFD, 0)
                    plantedHighFD = true
                }
                if rawNull != probeFD { Darwin.close(rawNull) }
            }
            defer {
                if plantedHighFD { Darwin.close(probeFD) }
            }
            // Prefer a Guard-spawned private kernel socketpair(AF_UNIX) on FD 3 over an ambient
            // guard.sock filesystem listener whenever Guard spawns SteeryLauncher/SteeryUI.
            let (childPID, clientFD) = try GuardDisclaimedSpawner.spawnDisclaimedWithSocketPair(
                executablePath: launcherBin,
                arguments: [
                    "--ipc-fd", "3",
                    "--profile", profilePath,
                    "--bundle", binDir,
                    "--target", selfBin,
                    "--target-arg", "--locked-ui-probe",
                ],
                environment: env
            )
            if plantedHighFD {
                Darwin.close(probeFD)
                plantedHighFD = false
            }
            defer { Darwin.close(clientFD) }

            let (hello, _) = try GuardIpcTransport.recvEnvelope(fd: clientFD)
            let launcherOK = hello.op == GuardIpcOp.sysLauncherReady.rawValue
                && hello.body["launcher_probes_passed"]?.boolValue == true

            // Negative proof: even a genuinely Seatbelt-confined peer MUST be rejected when
            // no peer identity pins are configured or when a wrong SHA-256/Team ID is pinned.
            let unpinnedHost = GuardDaemonHost(mode: .strictByok, socketPath: sockPath, allowedPeerPins: [])
            let emptyPinRejected: Bool
            do {
                _ = try unpinnedHost.verifyPeerAndBuildReadyEnvelope(peerFD: clientFD, allowUnconfinedInDebug: false)
                emptyPinRejected = false
            } catch {
                emptyPinRejected = true
            }
            let wrongPinHost = GuardDaemonHost(
                mode: .strictByok,
                socketPath: sockPath,
                allowedPeerPins: [
                    .pathAndSha256(path: selfBin, sha256Hex: String(repeating: "0", count: 64)),
                    .macTeamAndIdentifier(teamID: "TEAM000000", signingIdentifier: "dev.steery.ui.locked"),
                ]
            )
            let wrongPinRejected: Bool
            do {
                _ = try wrongPinHost.verifyPeerAndBuildReadyEnvelope(peerFD: clientFD, allowUnconfinedInDebug: false)
                wrongPinRejected = false
            } catch {
                wrongPinRejected = true
            }
            let unpinnedPeerRejected = emptyPinRejected && wrongPinRejected

            let (_, ready) = try host.verifyPeerAndBuildReadyEnvelope(peerFD: clientFD, allowUnconfinedInDebug: false)
            try GuardIpcTransport.sendEnvelope(fd: clientFD, envelope: ready)

            let (ack, _) = try GuardIpcTransport.recvEnvelope(fd: clientFD)
            var status: Int32 = 0
            Darwin.waitpid(childPID, &status, 0)

            let childHome = ack.body["home"]?.stringValue ?? ""
            let childTZ = ack.body["tz"]?.stringValue ?? ""
            let childLoc = ack.body["apple_locale"]?.stringValue ?? ""
            let childLangs = ack.body["apple_languages"]?.stringValue ?? ""
            let highFDClosed = ack.body["high_fd_closed"]?.boolValue == true
            let allOK = launcherOK && unpinnedPeerRejected && childHome == "/var/empty" && highFDClosed
                && childTZ == "Europe/Amsterdam" && !childLoc.isEmpty && !childLangs.isEmpty

            let report = LauncherVerifyReport(
                launcherReadyReceived: launcherOK,
                externalSandboxCheckDenied: true,
                peerIdentityVerified: true,
                unpinnedPeerRejected: unpinnedPeerRejected,
                guardReadyDelivered: true,
                childHomeEmpty: childHome == "/var/empty",
                highFDClosed: highFDClosed,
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

    private static func countOpenFDs() -> Int {
        guard let dir = Darwin.opendir("/dev/fd") else { return -1 }
        let dirFD = Darwin.dirfd(dir)
        var count = 0
        while let ent = Darwin.readdir(dir) {
            let parsed: Int32? = withUnsafePointer(to: &ent.pointee.d_name) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN) + 1) { cstr in
                    Int32(String(cString: cstr))
                }
            }
            if let fd = parsed, fd != dirFD {
                count += 1
            }
        }
        Darwin.closedir(dir)
        return count
    }

    private static func sendBytesWithFDs(sock: Int32, bytes: [UInt8], fds: [Int32]) -> Bool {
        var mutableBytes = bytes
        let align: (Int) -> Int = { ($0 + 3) & ~3 }
        let dataLen = fds.count * MemoryLayout<Int32>.size
        let hdrAlign = align(MemoryLayout<cmsghdr>.size)
        let ctrlLen = hdrAlign + align(dataLen)
        var ctrl = [UInt8](repeating: 0, count: ctrlLen)
        return mutableBytes.withUnsafeMutableBytes { iovBuf in
            ctrl.withUnsafeMutableBytes { ctrlBuf in
                var iov = iovec(iov_base: iovBuf.baseAddress, iov_len: iovBuf.count)
                var hdr = cmsghdr(
                    cmsg_len: socklen_t(hdrAlign + dataLen),
                    cmsg_level: SOL_SOCKET,
                    cmsg_type: SCM_RIGHTS
                )
                memcpy(ctrlBuf.baseAddress!, &hdr, MemoryLayout<cmsghdr>.size)
                for (idx, rawFD) in fds.enumerated() {
                    var fdCopy = rawFD
                    memcpy(
                        ctrlBuf.baseAddress!.advanced(by: hdrAlign + idx * MemoryLayout<Int32>.size),
                        &fdCopy,
                        MemoryLayout<Int32>.size
                    )
                }
                var msg = msghdr()
                msg.msg_iov = withUnsafeMutablePointer(to: &iov) { $0 }
                msg.msg_iovlen = 1
                msg.msg_control = ctrlBuf.baseAddress
                msg.msg_controllen = socklen_t(ctrlLen)
                while true {
                    let n = Darwin.sendmsg(sock, &msg, 0)
                    if n < 0 {
                        if errno == EINTR { continue }
                        return false
                    }
                    return n == iovBuf.count
                }
            }
        }
    }
    private static func base64URLUnpadded(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

private final class LoopbackHTTPSink: @unchecked Sendable {
    private let lock = NSLock()
    private var requests: [String] = []
    private var responseProvider: (@Sendable (String) -> String)?
    private var listenFD: Int32 = -1
    private(set) var port: UInt16 = 0

    func setResponseProvider(_ provider: (@Sendable (String) -> String)?) {
        lock.withLock { responseProvider = provider }
    }

    func start() -> Bool {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        var reuse: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0, Darwin.listen(fd, 8) == 0 else {
            Darwin.close(fd)
            return false
        }
        var boundAddr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRes = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.getsockname(fd, sa, &len)
            }
        }
        guard nameRes == 0 else {
            Darwin.close(fd)
            return false
        }
        self.port = UInt16(bigEndian: boundAddr.sin_port)
        self.listenFD = fd
        let serverFD = fd
        Thread.detachNewThread { [weak self] in
            while true {
                let conn = Darwin.accept(serverFD, nil, nil)
                if conn < 0 {
                    if errno == EINTR { continue }
                    break
                }
                defer { Darwin.close(conn) }
                var tv = timeval(tv_sec: 2, tv_usec: 0)
                _ = setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                var data = Data()
                var buf = [UInt8](repeating: 0, count: 4096)
                var expectedTotal: Int?
                while data.count < 128 * 1024 {
                    let n = Darwin.read(conn, &buf, buf.count)
                    if n <= 0 { break }
                    data.append(contentsOf: buf[0..<n])
                    if expectedTotal == nil, let sepRange = data.range(of: Data("\r\n\r\n".utf8)) {
                        let headerStr = String(data: data[..<sepRange.lowerBound], encoding: .utf8) ?? ""
                        var contentLen = 0
                        for line in headerStr.components(separatedBy: "\r\n") {
                            let parts = line.split(separator: ":", maxSplits: 1)
                            if parts.count == 2,
                               parts[0].trimmingCharacters(in: .whitespaces).lowercased() == "content-length",
                               let parsed = Int(parts[1].trimmingCharacters(in: .whitespaces)) {
                                contentLen = parsed
                            }
                        }
                        expectedTotal = sepRange.upperBound + contentLen
                    }
                    if let target = expectedTotal, data.count >= target {
                        break
                    }
                }
                var responseBody = "{\"ok\":true}"
                if let text = String(data: data, encoding: .utf8) {
                    self?.record(text)
                    if let provider = self?.currentResponseProvider() {
                        responseBody = provider(text)
                    }
                }
                let bodyBytes = Array(responseBody.utf8)
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(bodyBytes.count)\r\nConnection: close\r\n\r\n\(responseBody)"
                resp.withCString { ptr in
                    _ = Darwin.write(conn, ptr, strlen(ptr))
                }
            }
        }
        return true
    }

    private func record(_ text: String) {
        lock.withLock { requests.append(text) }
    }

    private func currentResponseProvider() -> (@Sendable (String) -> String)? {
        lock.withLock { responseProvider }
    }

    func capturedRequests() -> [String] {
        lock.withLock { requests }
    }

    func stop() {
        let fd = lock.withLock { () -> Int32 in
            let current = listenFD
            listenFD = -1
            return current
        }
        if fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
    }
}

private final class PasteCaptureBox: @unchecked Sendable {
    private let lock = NSLock()
    private var text: String?

    func set(_ value: String) {
        lock.withLock { text = value }
    }

    func get() -> String? {
        lock.withLock { text }
    }
}
#endif
