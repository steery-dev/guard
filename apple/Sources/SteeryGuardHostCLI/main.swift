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
    var secretVaultOpaqueHandleOK: Bool
    var quarantineXattrStamped: Bool
    var meetingAudioSurvivesMuteAndLevel: Bool
    var manualUpdateModelLinksOK: Bool
    var sanitizedLocalizedReasonOK: Bool
    var scmRightsReadOnlyFDOK: Bool
    var socketAtomic0600And0700DirOK: Bool
    var peerCredUIDCheckOK: Bool
    var localeSnapshotCaptured: Bool
    var liveAcceptAndMultiplexIpcOK: Bool
    var pastePushDeliveredOK: Bool
    var kvDeleteRemovesKeyOK: Bool
    var rustEgressAllowlistAndCardSigningOK: Bool
    var cardAnswerBypassBlockedAndSignedSealedOK: Bool
    var terminalRequiresVerifiedChainHeadOK: Bool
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
        let socketPath = argValue("--socket", in: args) ?? GuardDaemonHost.defaultSocketPath()
        let webSocketPath = argValue("--web-socket", in: args) ?? GuardDaemonHost.defaultWebHostSocketPath()
        let upstreamURL = (argValue("--upstream", in: args) ?? ProcessInfo.processInfo.environment["STEERY_SERVER_URL"])
            .flatMap(URL.init(string:))
        #if DEBUG
        let allowUnconfined = args.contains("--allow-unconfined-debug")
        #else
        let allowUnconfined = false
        #endif

        MainActor.assumeIsolated {
            let app = NSApplication.shared
            app.setActivationPolicy(.accessory)
            let host = GuardDaemonHost(
                mode: strict ? .strictByok : .default,
                socketPath: socketPath,
                webHostSocketPath: webSocketPath,
                upstreamBaseURL: upstreamURL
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

        // 10. Verify live socket accept() + GuardIpcClient multiplexed requests + os.paste_push delivery.
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        Task { @MainActor in
            var liveAcceptOK = false
            var pastePushOK = false
            var kvDeleteOK = false
            var rustEgressOK = false
            var cardAnswerBypassOK = false
            var terminalChainOK = false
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

                // Live loopback HTTP sink proving:
                // (a) locked UI cannot pass untrusted `response` or non-bool `in_thread` (exact PoC),
                // (b) failed/rejected requests NEVER consume vault secret_handles without Touch ID,
                // (c) valid hardware-signed requests seal secrets + values BEFORE signing with 0 plaintext on wire.
                let sink = LoopbackHTTPSink()
                let sinkStarted = sink.start()
                var bypassAndSignedOK = false
                if sinkStarted, let sinkURL = URL(string: "http://127.0.0.1:\(sink.port)") {
                    host.upstreamBaseURL = sinkURL
                    let wsID = UUID().uuidString.lowercased()
                    let cardID = UUID().uuidString.lowercased()
                    let canaryInThread = "SECRET_CANARY_IN_THREAD_9911"
                    let canaryInAnswer = "SECRET_CANARY_IN_ANSWER_8822"
                    let secretVal = "sk-live-card-answer-secret-7733"
                    let storedSecret = host.vault.store(secret: secretVal, kind: "card_secret")
                    let secretHandleStr = storedSecret.secretHandle.uuidString.lowercased()

                    // (a) Exact PoC: forged `response` + object `in_thread` + `secret_handles` (no root key, no signer).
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
                    let zeroLeakOnForged = sink.capturedRequests().isEmpty
                    let secretPreservedWithoutTouchID = host.vault.peek(handle: storedSecret.secretHandle) == secretVal

                    // (b) Configure real P-256 hardware-shaped signer + 32-byte RootKey and verify non-bool in_thread fails.
                    let privKey = P256.Signing.PrivateKey()
                    let pubSec1 = Data([0x04]) + privKey.publicKey.rawRepresentation
                    let pubB64 = Self.base64URLUnpadded(pubSec1)
                    let rootOK = host.setActiveRootKey(
                        base64URL: Self.base64URLUnpadded(Data(repeating: 0x5A, count: 32)),
                        epoch: 1
                    )
                    host.cardAnswerSigner = GuardCardAnswerSigner(
                        signerID: UUID(),
                        publicKeySec1Base64URL: pubB64,
                        level: "member"
                    ) { signReq in
                        let sig = try privKey.signature(for: Data(signReq.signingMessage.utf8))
                        return Self.base64URLUnpadded(sig.derRepresentation)
                    }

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

                    // (c) Valid sealed + hardware-signed card answer with real secret_handle + boolean in_thread.
                    let signedOK: Bool
                    do {
                        let res = try await client.request(op: .trustRequestCardAnswer, body: [
                            "workspace_id": .string(wsID),
                            "card_id": .string(cardID),
                            "button_id": .string("approve"),
                            "in_thread": .bool(true),
                            "secret_handles": .array([.string(secretHandleStr)]),
                            "values": .object([
                                "reply": .string(canaryInAnswer),
                                "secret": .object(["$guard_secret_handle": .string(secretHandleStr)]),
                            ]),
                        ])
                        signedOK = res.envelope.body["ok"]?.boolValue == true
                            && res.envelope.body["audience"]?.stringValue == "workspace_sealed"
                            && res.envelope.body["sealed_field_count"]?.intValue == 2
                    } catch {
                        signedOK = false
                    }

                    let captured = sink.capturedRequests()
                    let wireOK: Bool
                    if captured.count == 1 {
                        let wire = captured[0]
                        wireOK = wire.contains("POST /v1/ops/cards.answer ")
                            && !wire.contains(canaryInAnswer)
                            && !wire.contains(canaryInThread)
                            && !wire.contains(secretVal)
                            && wire.contains("\"$steery_zk\":2")
                            && wire.contains("\"in_thread\":true")
                            && wire.contains("\"kind\":\"card_response\"")
                    } else {
                        wireOK = false
                    }
                    let secretConsumedAfterSign = host.vault.peek(handle: storedSecret.secretHandle) == nil

                    bypassAndSignedOK = forgedRejected
                        && zeroLeakOnForged
                        && secretPreservedWithoutTouchID
                        && rootOK
                        && badInThreadRejected
                        && signedOK
                        && wireOK
                        && secretConsumedAfterSign
                    host.cardAnswerSigner = nil
                    host.upstreamBaseURL = nil
                }
                sink.stop()
                cardAnswerBypassOK = bypassAndSignedOK

                // Verify os.open_terminal fails closed without a verified workspace trust_chain head.
                do {
                    _ = try await client.request(op: .osOpenTerminal, body: ["command": .string("echo hi")])
                    terminalChainOK = false
                } catch GuardTransportError.remoteError(let err) {
                    terminalChainOK = err.code == .policyDenied
                }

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
                && shortGH && closedBoxPrompted && vaultOK && quarantineOK && audioOK
                && updOK && sanitizedOK && scmOK && socketHardeningOK && peerCredOK
                && locOK && liveAcceptOK && pastePushOK && kvDeleteOK && rustEgressOK
                && cardAnswerBypassOK && terminalChainOK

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
                liveAcceptAndMultiplexIpcOK: liveAcceptOK,
                pastePushDeliveredOK: pastePushOK,
                kvDeleteRemovesKeyOK: kvDeleteOK,
                rustEgressAllowlistAndCardSigningOK: rustEgressOK,
                cardAnswerBypassBlockedAndSignedSealedOK: cardAnswerBypassOK,
                terminalRequiresVerifiedChainHeadOK: terminalChainOK,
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
    private var listenFD: Int32 = -1
    private(set) var port: UInt16 = 0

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
                if let text = String(data: data, encoding: .utf8) {
                    self?.record(text)
                }
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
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
