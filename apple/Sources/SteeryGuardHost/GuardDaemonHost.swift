#if os(macOS)
import AppKit
import CryptoKit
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

    /// Spawns a disclaimed helper (`SteeryLauncher` / locked `SteeryUI`) connected directly over
    /// a Guard-owned private kernel `socketpair(AF_UNIX)` inherited on `ipcFD` (default FD 3)
    /// with `POSIX_SPAWN_CLOEXEC_DEFAULT` (no ambient filesystem `guard.sock` listener exposed).
    public static func spawnDisclaimedWithSocketPair(
        executablePath: String,
        arguments: [String],
        environment: [String: String],
        ipcFD: Int32 = 3
    ) throws -> (pid: pid_t, guardFD: Int32) {
        let (guardFD, childFD) = try GuardIpcTransport.createSocketPair()
        let tmpIPC = Darwin.fcntl(childFD, F_DUPFD_CLOEXEC, max(4, ipcFD + 1))
        Darwin.close(childFD)
        guard tmpIPC >= 0 else {
            let err = errno
            Darwin.close(guardFD)
            throw GuardTransportError.posix(err, "F_DUPFD_CLOEXEC failed for socketpair child FD")
        }
        defer { Darwin.close(tmpIPC) }

        var attr: posix_spawnattr_t?
        if posix_spawnattr_init(&attr) != 0 {
            let err = errno
            Darwin.close(guardFD)
            throw GuardTransportError.posix(err, "posix_spawnattr_init failed")
        }
        defer { posix_spawnattr_destroy(&attr) }

        let flagsRC = posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT))
        if flagsRC != 0 {
            Darwin.close(guardFD)
            throw GuardTransportError.posix(
                flagsRC,
                "posix_spawnattr_setflags(POSIX_SPAWN_CLOEXEC_DEFAULT) failed"
            )
        }

        if let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "responsibility_spawnattrs_setdisclaim") {
            let fn = unsafeBitCast(sym, to: DisclaimFn.self)
            _ = fn(&attr, 1)
        }

        var actions: posix_spawn_file_actions_t?
        if posix_spawn_file_actions_init(&actions) != 0 {
            let err = errno
            Darwin.close(guardFD)
            throw GuardTransportError.posix(err, "posix_spawn_file_actions_init failed")
        }
        defer { posix_spawn_file_actions_destroy(&actions) }

        let dupRC = posix_spawn_file_actions_adddup2(&actions, tmpIPC, ipcFD)
        if dupRC != 0 {
            Darwin.close(guardFD)
            throw GuardTransportError.posix(dupRC, "posix_spawn_file_actions_adddup2 failed")
        }

        var argv: [UnsafeMutablePointer<CChar>?] = ([executablePath] + arguments).map { strdup($0) }
        argv.append(nil)
        defer { argv.forEach { if let p = $0 { free(p) } } }

        var envp: [UnsafeMutablePointer<CChar>?] = environment.map { strdup("\($0.key)=\($0.value)") }
        envp.append(nil)
        defer { envp.forEach { if let p = $0 { free(p) } } }

        var pid: pid_t = 0
        let rc = posix_spawn(&pid, executablePath, &actions, &attr, &argv, &envp)
        if rc != 0 {
            Darwin.close(guardFD)
            throw GuardTransportError.posix(rc, "posix_spawn disclaimed socketpair failed")
        }
        return (pid, guardFD)
    }
}

/// Thread-safe per-peer IPC writer serializing replies and asynchronous Guard-pushed events
/// (such as `os.paste_push`) over one connected `AF_UNIX` client socket.
public final class GuardPeerConnection: @unchecked Sendable {
    public let fd: Int32
    private let writeLock = NSLock()
    private var closed = false

    public init(fd: Int32) {
        self.fd = fd
    }

    public func send(_ envelope: GuardWireEnvelope, attachFD: Int32? = nil) throws {
        try writeLock.withLock {
            guard !closed else { throw GuardTransportError.closed }
            try GuardIpcTransport.sendEnvelope(fd: fd, envelope: envelope, attachFD: attachFD)
        }
    }

    public func close() {
        writeLock.withLock {
            guard !closed else { return }
            closed = true
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
    }
}

/// Signing request passed to the host's hardware Secure Enclave / Touch ID signer when
/// a locked UI peer submits `trust.request_card_answer`.
/// `cardTitle`, `buttonLabel`, `contentSha256`, `stance`, `actionHash`, `actionSummary`, and
/// `chainHeadHash` are derived strictly inside Guard from `/v1/ops/cards.get` and the verified
/// workspace `trust_chain`, and confirmed via `TouchIDConfirmationController` BEFORE signing.
/// `sealedAnswer` and `signingMessage` are produced by Rust `steery-guard-core` AFTER resolving
/// `secret_handles` and WRK_e-sealing every field so the hardware signature covers the exact
/// sealed answer bytes sent to `/v1/ops/cards.answer`.
public struct GuardCardAnswerSignRequest: Sendable {
    public let workspaceID: String
    public let cardID: String
    public let cardTitle: String
    public let buttonID: String
    public let buttonLabel: String
    public let contentSha256: String
    public let stance: String
    public let actionHash: String?
    public let actionSummary: String
    public let chainHeadHash: String
    public let fieldNames: [String]
    public let secretHandleCount: Int
    public let inThread: Bool?
    public let signingMessage: String
    public let sealedAnswer: [String: GuardJSONValue]
    public let unsignedEnvelope: [String: GuardJSONValue]
}

/// Hardware Touch ID / Secure Enclave card-answer signer configured inside Guard.
/// Returns a base64url unpadded P-256 ECDSA DER signature over `request.signingMessage`.
public struct GuardCardAnswerSigner: Sendable {
    public let signerID: UUID
    public let publicKeySec1Base64URL: String
    public let level: String
    public let sign: @MainActor (GuardCardAnswerSignRequest) async throws -> String

    public init(
        signerID: UUID,
        publicKeySec1Base64URL: String,
        level: String = "member",
        sign: @escaping @MainActor (GuardCardAnswerSignRequest) async throws -> String
    ) {
        self.signerID = signerID
        self.publicKeySec1Base64URL = publicKeySec1Base64URL
        self.level = level
        self.sign = sign
    }
}

/// Thread-safe bounded slot counter capping concurrent accepted IPC peer threads.
private final class GuardPeerSlotCounter: @unchecked Sendable {
    private let lock = NSLock()
    private let limit: Int
    private var active: Int = 0

    init(limit: Int) {
        self.limit = max(1, limit)
    }

    func tryAcquire() -> Bool {
        lock.withLock {
            guard active < limit else { return false }
            active += 1
            return true
        }
    }

    func release() {
        lock.withLock {
            active = max(0, active - 1)
        }
    }
}

/// Unified ONE-Guard macOS resident daemon (`SteeryGuard.app`, `dev.steery.guard`, `LSUIElement=true`).
/// Holds all TCC permissions, Keychain/Secure Enclave custody, runtime menu bar item, active
/// meeting recordings, `Cmd+V` push paste, Touch ID/Secret/URL/Update/Crash sheets, and `~/.config/steery/run/guard.sock`.
///
/// All catalog and card-answer network egress routes exclusively through the shared Rust
/// `steery-guard-core::egress` policy + ZK sealing + response secret scrubbing boundary
/// (`SteeryGuardEgressClient`) — never through raw plaintext Swift HTTP requests.
@MainActor
public final class GuardDaemonHost {
    public nonisolated static let maxConcurrentPeers: Int = 64
    public nonisolated static let peerIOTimeoutMs: Int = 30_000
    public nonisolated static let defaultWebHostDeadlineMs: Int = 15_000

    public let mode: GuardMode
    public let socketPath: String
    public let guardVersion: String
    public var webHostSocketPath: String?
    public var upstreamBaseURL: URL? {
        didSet {
            egressClient.setUpstream(baseURL: upstreamBaseURL, bearerToken: upstreamBearerToken)
        }
    }
    public var upstreamBearerToken: String? {
        didSet {
            egressClient.setUpstream(baseURL: upstreamBaseURL, bearerToken: upstreamBearerToken)
        }
    }

    /// Hardware Touch ID / Secure Enclave signer for `trust.request_card_answer`.
    /// Untrusted `SteeryUI` peers can NEVER supply pre-signed `response` payloads; when unset,
    /// `trust.request_card_answer` fails closed before touching the secret vault.
    public var cardAnswerSigner: GuardCardAnswerSigner? {
        didSet {
            _ = egressClient.setTrustedSignerKey(base64URL: cardAnswerSigner?.publicKeySec1Base64URL)
        }
    }

    /// Real verified `trust_chain` head hash established via Rust `SteeryGuardCoreFFI.verifyChain`.
    /// Required before `os.open_terminal` Touch ID prompts so no fabricated placeholder chain head is shown.
    public private(set) var verifiedChainHeadHash: String?

    /// Allowed peer binary/code-signature pins required on `guard.sock` (empty fails closed).
    public var allowedPeerPins: [SteeryGuardCoreFFI.PeerIdentityPin]

    public let vault: GuardSecretVault
    public let urlPolicy: GuardURLPolicyStore
    public let sheetGate: GuardInteractiveSheetGate
    public let touchID: TouchIDConfirmationController
    public let secretEntry: GuardSecretEntryController
    public let urlConsent: GuardURLConsentController
    public let updateApproval: GuardUpdateApprovalController
    public let crashRecovery: GuardCrashRecoveryController
    public let pasteHotkey: GuardPasteHotkeyController
    public let features: GuardMacFeatureRouter

    private let egressClient: SteeryGuardEgressClient
    private let peerSlots = GuardPeerSlotCounter(limit: GuardDaemonHost.maxConcurrentPeers)
    private var listenFD: Int32 = -1
    private var boundSocketIdentity: (dev: dev_t, ino: ino_t)?
    private var serving = false
    private var activePeers: [Int32: GuardPeerConnection] = [:]
    private var activePeerPIDs: [Int32: pid_t] = [:]
    private var uiMonitorSource: DispatchSourceProcess?

    public init(
        mode: GuardMode = .strictByok,
        socketPath: String = GuardDaemonHost.defaultSocketPath(),
        guardVersion: String = "guard-v1.0.0",
        webHostSocketPath: String? = nil,
        upstreamBaseURL: URL? = nil,
        upstreamBearerToken: String? = nil,
        allowedPeerPins: [SteeryGuardCoreFFI.PeerIdentityPin] = []
    ) {
        self.mode = mode
        self.socketPath = socketPath
        self.guardVersion = guardVersion
        self.webHostSocketPath = webHostSocketPath
        self.upstreamBaseURL = upstreamBaseURL
        self.upstreamBearerToken = upstreamBearerToken
        self.allowedPeerPins = allowedPeerPins
        self.egressClient = SteeryGuardEgressClient(mode: mode)
        self.egressClient.setUpstream(baseURL: upstreamBaseURL, bearerToken: upstreamBearerToken)
        let vault = GuardSecretVault()
        let urlPolicy = GuardURLPolicyStore()
        let sheetGate = GuardInteractiveSheetGate()
        let touchID = TouchIDConfirmationController(sheetGate: sheetGate)
        let secretEntry = GuardSecretEntryController(vault: vault, sheetGate: sheetGate)
        let urlConsent = GuardURLConsentController(policy: urlPolicy, sheetGate: sheetGate)
        self.vault = vault
        self.urlPolicy = urlPolicy
        self.sheetGate = sheetGate
        self.touchID = touchID
        self.secretEntry = secretEntry
        self.urlConsent = urlConsent
        self.updateApproval = GuardUpdateApprovalController(touchID: touchID, sheetGate: sheetGate)
        self.crashRecovery = GuardCrashRecoveryController()
        self.pasteHotkey = GuardPasteHotkeyController()
        self.features = GuardMacFeatureRouter(
            touchID: touchID,
            secretEntry: secretEntry,
            urlConsent: urlConsent,
            sheetGate: sheetGate
        )
    }

    /// Configures the active 32-byte workspace/member root key (base64url unpadded) and epoch
    /// inside the shared Rust `steery-guard-core` ZK sealing boundary.
    @discardableResult
    public func setActiveRootKey(base64URL: String?, epoch: UInt64) -> Bool {
        egressClient.setRootKey(base64URL: base64URL, epoch: epoch)
    }

    /// Verifies a workspace `trust_chain` through Rust `steery-guard-core`, binds it into the
    /// shared egress gate for `cards.answer` signature authorization, and records its verified
    /// head hash for Touch ID confirmation prompts.
    @discardableResult
    public func updateVerifiedChain(
        entriesJSON: String,
        expectedWorkspaceID: String,
        pinnedGenesis: String? = nil,
        pinnedHead: String? = nil
    ) throws -> SteeryGuardCoreFFI.ChainVerificationResult {
        let res = try egressClient.setVerifiedChain(
            entriesJSON: entriesJSON,
            expectedWorkspaceID: expectedWorkspaceID,
            pinnedGenesis: pinnedGenesis,
            pinnedHead: pinnedHead
        )
        guard res.ok, let head = res.headHash, !head.isEmpty else {
            throw GuardErrorBody(
                code: .policyDenied,
                message: res.error ?? "workspace trust_chain verification failed"
            )
        }
        self.verifiedChainHeadHash = head
        return res
    }

    public static func defaultSocketPath() -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return "\(home)/.config/steery/run/guard.sock"
    }

    public static func defaultWebHostSocketPath() -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return "\(home)/.config/steery/run/webhost.sock"
    }

    /// Binds `~/.config/steery/run/guard.sock` inside a verified owner-only `0700` directory
    /// via a staged sibling path (`chmod 0600` -> `listen` -> atomic `rename`) so the published
    /// socket inode is `0600` from creation without mutating process-global `umask`.
    public func bindSocket() throws -> Int32 {
        let fd = try GuardIpcTransport.bindUnixSocket(path: socketPath, backlog: 16)
        self.listenFD = fd
        var st = stat()
        if socketPath.withCString({ Darwin.lstat($0, &st) }) == 0,
           (st.st_mode & S_IFMT) == S_IFSOCK {
            self.boundSocketIdentity = (dev: st.st_dev, ino: st.st_ino)
        } else {
            self.boundSocketIdentity = nil
        }
        return fd
    }

    /// Binds (if not yet bound) and starts the live background `accept()` + bounded per-peer IPC dispatch loop.
    @discardableResult
    public func startServing(allowUnconfinedInDebug: Bool = false) throws -> Int32 {
        let fd = listenFD >= 0 ? listenFD : try bindSocket()
        guard !serving else { return fd }
        serving = true

        let acceptThread = Thread { [weak self] in
            self?.runAcceptLoop(listenFD: fd, allowUnconfinedInDebug: allowUnconfinedInDebug)
        }
        acceptThread.name = "dev.steery.guard.accept"
        acceptThread.qualityOfService = .userInitiated
        acceptThread.start()
        return fd
    }

    /// Broadcasts a Guard-pushed `os.paste_push` event to matching frontmost UI peers (or all active peers).
    public func pushPasteToPeers(_ payload: GuardPastePushPayload) {
        var body: [String: GuardJSONValue] = [
            "kind": .string(payload.attachmentIDs.isEmpty ? "text" : "attachments"),
        ]
        if let text = payload.textUTF8 {
            body["text"] = .string(text)
        }
        if !payload.attachmentIDs.isEmpty {
            body["attachment_ids"] = .array(payload.attachmentIDs.map { .string($0.uuidString.lowercased()) })
        }
        let evt = GuardWireEnvelope(id: 0, kind: .evt, op: .osPastePush, body: body)
        let frontPID = NSWorkspace.shared.frontmostApplication?.processIdentifier
        let matching = activePeers.filter { fd, _ in
            guard let frontPID else { return false }
            return activePeerPIDs[fd] == frontPID
        }
        let targets = matching.isEmpty ? activePeers : matching
        for conn in targets.values {
            _ = try? conn.send(evt)
        }
    }

    private nonisolated func runAcceptLoop(listenFD: Int32, allowUnconfinedInDebug: Bool) {
        while true {
            let clientFD = Darwin.accept(listenFD, nil, nil)
            if clientFD < 0 {
                if errno == EINTR { continue }
                // Socket closed by stop() or fatal listener error.
                return
            }
            _ = Darwin.fcntl(clientFD, F_SETFD, FD_CLOEXEC)

            guard peerSlots.tryAcquire() else {
                Darwin.close(clientFD)
                continue
            }
            do {
                try GuardIpcTransport.setSocketTimeouts(fd: clientFD, timeoutMs: Self.peerIOTimeoutMs)
            } catch {
                Darwin.close(clientFD)
                peerSlots.release()
                continue
            }

            let conn = GuardPeerConnection(fd: clientFD)
            let slots = self.peerSlots
            let peerThread = Thread { [weak self] in
                defer { slots.release() }
                self?.runPeerLoop(conn: conn, allowUnconfinedInDebug: allowUnconfinedInDebug)
            }
            peerThread.name = "dev.steery.guard.peer.\(clientFD)"
            peerThread.qualityOfService = .userInitiated
            peerThread.start()
        }
    }

    private nonisolated func runPeerLoop(conn: GuardPeerConnection, allowUnconfinedInDebug: Bool) {
        defer {
            conn.close()
            Task { @MainActor [weak self] in
                self?.unregisterPeer(fd: conn.fd)
            }
        }

        // Step 1: Read initial envelope (either `sys.launcher_ready` from SteeryLauncher,
        // or a direct first request when allowUnconfinedInDebug is enabled in DEBUG builds).
        guard let (firstEnv, firstAttachedFD) = try? GuardIpcTransport.recvEnvelope(fd: conn.fd) else {
            return
        }

        let permitDirectInDebug: Bool
        #if DEBUG
        permitDirectInDebug = allowUnconfinedInDebug
        #else
        permitDirectInDebug = false
        #endif

        let isLauncherHello = firstEnv.op == GuardIpcOp.sysLauncherReady.rawValue
        if !isLauncherHello && !permitDirectInDebug {
            if let firstAttachedFD { Darwin.close(firstAttachedFD) }
            let err = GuardWireEnvelope.error(
                id: firstEnv.id,
                op: firstEnv.op,
                code: .policyDenied,
                message: "expected sys.launcher_ready handshake"
            )
            _ = try? conn.send(err)
            return
        }

        // Step 2: Verify peer effective UID (`LOCAL_PEERCRED`) and external kernel confinement
        // (`LOCAL_PEERPID` + `sandbox_check`) and send `sys.guard_ready`.
        let sem = DispatchSemaphore(value: 0)
        let box = HandshakeResultBox()

        Task { @MainActor [weak self] in
            defer { sem.signal() }
            guard let self else {
                box.setError("host deallocated")
                return
            }
            do {
                let (pid, ready) = try self.verifyPeerAndBuildReadyEnvelope(
                    peerFD: conn.fd,
                    allowUnconfinedInDebug: allowUnconfinedInDebug
                )
                box.setSuccess(pid: pid, ready: ready)
                self.registerPeer(conn: conn, pid: pid_t(pid))
            } catch {
                box.setError("\(error)")
            }
        }
        sem.wait()

        let (verifiedPID, readyEnvelope, verifyError) = box.take()
        guard let ready = readyEnvelope, verifyError == nil else {
            if let firstAttachedFD { Darwin.close(firstAttachedFD) }
            let err = GuardWireEnvelope.error(
                id: firstEnv.id,
                op: firstEnv.op,
                code: .sandboxSelfTestFailed,
                message: verifyError ?? "peer confinement verification failed"
            )
            _ = try? conn.send(err)
            return
        }

        if (try? conn.send(ready)) == nil {
            if let firstAttachedFD { Darwin.close(firstAttachedFD) }
            return
        }

        let peerPID = pid_t(verifiedPID)
        if !isLauncherHello {
            dispatchAsyncToHost(
                env: firstEnv,
                attachedFD: firstAttachedFD,
                peerPID: peerPID,
                allowUnconfinedInDebug: allowUnconfinedInDebug,
                conn: conn
            )
        } else if let firstAttachedFD {
            Darwin.close(firstAttachedFD)
        }

        // Step 3: Live multiplexed request dispatch loop.
        while true {
            let env: GuardWireEnvelope
            let attachedFD: Int32?
            do {
                (env, attachedFD) = try GuardIpcTransport.recvEnvelope(fd: conn.fd)
            } catch {
                return
            }
            if env.kind != .req {
                if let attachedFD { Darwin.close(attachedFD) }
                continue
            }
            if env.op == GuardIpcOp.sysShutdown.rawValue {
                if let attachedFD { Darwin.close(attachedFD) }
                let ack = GuardWireEnvelope(
                    id: env.id,
                    kind: .res,
                    op: .sysShutdown,
                    body: ["ok": .bool(true)]
                )
                _ = try? conn.send(ack)
                return
            }
            dispatchAsyncToHost(
                env: env,
                attachedFD: attachedFD,
                peerPID: peerPID,
                allowUnconfinedInDebug: allowUnconfinedInDebug,
                conn: conn
            )
        }
    }

    private func registerPeer(conn: GuardPeerConnection, pid: pid_t) {
        activePeers[conn.fd] = conn
        activePeerPIDs[conn.fd] = pid
        pasteHotkey.addObservedPeer(
            pid: pid,
            registerAttachment: { [weak self] url in
                self?.features.ingestDroppedFile(url: url)?.id
            },
            onPastePush: { [weak self] payload in
                self?.pushPasteToPeers(payload)
            }
        )
    }

    private func unregisterPeer(fd: Int32) {
        activePeers.removeValue(forKey: fd)
        if let removedPID = activePeerPIDs.removeValue(forKey: fd) {
            let stillActive = activePeerPIDs.values.contains(removedPID)
            if !stillActive {
                pasteHotkey.removeObservedPeer(pid: removedPID)
            }
        }
    }

    private nonisolated func dispatchAsyncToHost(
        env: GuardWireEnvelope,
        attachedFD: Int32?,
        peerPID: pid_t,
        allowUnconfinedInDebug: Bool,
        conn: GuardPeerConnection
    ) {
        Task { @MainActor [weak self] in
            guard let self else {
                if let attachedFD { Darwin.close(attachedFD) }
                return
            }
            let (reply, outFD) = await self.dispatchRequest(
                env,
                attachedFD: attachedFD,
                peerPID: peerPID,
                allowUnconfinedInDebug: allowUnconfinedInDebug
            )
            _ = try? conn.send(reply, attachFD: outFD)
            if let outFD {
                Darwin.close(outFD)
            }
        }
    }

    /// Dispatches one validated IPC request envelope on `@MainActor` and returns the matching
    /// `res`/`err` envelope (same `id`) plus an optional `SCM_RIGHTS` read-only FD.
    /// Blocking network and WebHost IPC execute off `@MainActor` inside Rust / background tasks.
    public func dispatchRequest(
        _ req: GuardWireEnvelope,
        attachedFD: Int32? = nil,
        peerPID: pid_t,
        allowUnconfinedInDebug: Bool = false
    ) async -> (GuardWireEnvelope, Int32?) {
        defer {
            if let attachedFD { Darwin.close(attachedFD) }
        }
        guard let op = GuardIpcOp(rawValue: req.op) else {
            return (
                GuardWireEnvelope.error(
                    id: req.id,
                    op: req.op,
                    code: .policyDenied,
                    message: "unknown or disallowed Guard IPC op `\(req.op)`"
                ),
                nil
            )
        }

        switch op {
        case .sysPing:
            return (
                GuardWireEnvelope(id: req.id, kind: .res, op: .sysPing, body: req.body),
                nil
            )

        case .sysLog:
            let category = req.body["category"]?.stringValue ?? "ui"
            let level = req.body["level"]?.stringValue ?? "info"
            let message = req.body["message"]?.stringValue ?? ""
            features.forwardLockedUILog(category: category, level: level, message: message)
            return (
                GuardWireEnvelope(id: req.id, kind: .res, op: .sysLog, body: ["logged": .bool(true)]),
                nil
            )

        case .sysFocusYield:
            NSApp.activate(ignoringOtherApps: true)
            return (
                GuardWireEnvelope(id: req.id, kind: .res, op: .sysFocusYield, body: ["yielded": .bool(true)]),
                nil
            )

        case .sysShutdown:
            return (
                GuardWireEnvelope(id: req.id, kind: .res, op: .sysShutdown, body: ["ok": .bool(true)]),
                nil
            )

        case .trustRequestSecretInput:
            let kind = req.body["kind"]?.stringValue ?? "card_secret"
            let label = req.body["label"]?.stringValue ?? "Secret"
            let placeholder = req.body["placeholder"]?.stringValue ?? "Enter secret"
            let allowedHosts = req.body["allowed_hosts"]?.arrayValue?.compactMap(\.stringValue) ?? []
            let inputReq = GuardSecretInputRequest(
                kind: kind,
                label: label,
                placeholder: placeholder,
                allowedHosts: allowedHosts
            )
            switch await features.requestSecretInputOutcome(inputReq) {
            case .saved(let result):
                return (
                    GuardWireEnvelope(
                        id: req.id,
                        kind: .res,
                        op: .trustRequestSecretInput,
                        body: [
                            "secret_handle": .string(result.secretHandle.uuidString.lowercased()),
                            "label_hint": .string(result.labelHint),
                        ]
                    ),
                    nil
                )
            case .busy:
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "another Guard interactive confirmation is already active"
                    ),
                    nil
                )
            case .overlayTamperDetected(let hit):
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "overlay tamper detected above Guard Secret Entry panel (owner=\(hit.ownerName), pid=\(hit.ownerPID))"
                    ),
                    nil
                )
            case .cancelled:
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .cancelled,
                        message: "secret input cancelled"
                    ),
                    nil
                )
            }

        case .trustRequestCardAnswer:
            // Never accept untrusted `response` payloads or peer-controlled signing hashes/stance
            // from a locked SteeryUI peer. Guard fetches & verifies the card directly and derives
            // content_sha256, action_hash, and stance strictly inside Guard.
            if req.body["response"] != nil {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "locked peer cannot supply pre-signed response; Guard seals and hardware-signs card answers"
                    ),
                    nil
                )
            }
            if req.body["content_sha256"] != nil
                || req.body["action_hash"] != nil
                || req.body["stance"] != nil {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "locked peer cannot supply content_sha256, action_hash, or stance; Guard derives them from the verified card"
                    ),
                    nil
                )
            }
            let allowedKeys: Set<String> = [
                "workspace_id",
                "card_id",
                "button_id",
                "values",
                "payload",
                "secret_handles",
                "attachment_ids",
                "in_thread",
            ]
            for key in req.body.keys where !allowedKeys.contains(key) {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .schemaViolation,
                        message: "unexpected field `\(key)` in trust.request_card_answer"
                    ),
                    nil
                )
            }
            guard let wsRaw = req.body["workspace_id"]?.stringValue,
                  let wsUUID = UUID(uuidString: wsRaw),
                  let cardRaw = req.body["card_id"]?.stringValue,
                  let cardUUID = UUID(uuidString: cardRaw) else {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .schemaViolation,
                        message: "trust.request_card_answer requires valid workspace_id and card_id UUIDs"
                    ),
                    nil
                )
            }
            guard let rawValues = req.body["values"]?.objectValue else {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .schemaViolation,
                        message: "trust.request_card_answer requires values object"
                    ),
                    nil
                )
            }
            let buttonID: String
            if let rawButton = req.body["button_id"] {
                guard let btn = rawButton.stringValue else {
                    return (
                        GuardWireEnvelope.error(
                            id: req.id,
                            op: req.op,
                            code: .schemaViolation,
                            message: "trust.request_card_answer button_id must be a string"
                        ),
                        nil
                    )
                }
                buttonID = btn
            } else {
                buttonID = ""
            }
            let inThread: Bool?
            if let rawInThread = req.body["in_thread"] {
                guard case .bool(let b) = rawInThread else {
                    return (
                        GuardWireEnvelope.error(
                            id: req.id,
                            op: req.op,
                            code: .schemaViolation,
                            message: "trust.request_card_answer in_thread must be a boolean"
                        ),
                        nil
                    )
                }
                inThread = b
            } else {
                inThread = nil
            }
            let handles: [UUID]
            do {
                handles = try parseStrictHandleUUIDs(req.body["secret_handles"])
            } catch let err as GuardErrorBody {
                return (
                    GuardWireEnvelope(id: req.id, kind: .err, op: .trustRequestCardAnswer, body: err.toJSONBody()),
                    nil
                )
            } catch {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .schemaViolation,
                        message: "invalid secret_handles array"
                    ),
                    nil
                )
            }
            guard let signer = cardAnswerSigner else {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "hardware card answer signer is not configured"
                    ),
                    nil
                )
            }
            guard let chainHead = verifiedChainHeadHash, !chainHead.isEmpty else {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "verified workspace trust_chain head required before signing card answer"
                    ),
                    nil
                )
            }

            let wsID = wsUUID.uuidString.lowercased()
            let cardID = cardUUID.uuidString.lowercased()
            let rawPayload = req.body["payload"]

            // Snapshot vault secrets WITHOUT consuming yet so failed verification, cancelled
            // Touch ID, or overlay tamper never consumes handles.
            let resolvedSecrets: [String: String]
            do {
                resolvedSecrets = try snapshotVaultSecrets(for: handles)
            } catch let err as GuardErrorBody {
                return (
                    GuardWireEnvelope(id: req.id, kind: .err, op: .trustRequestCardAnswer, body: err.toJSONBody()),
                    nil
                )
            } catch {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .notFound,
                        message: "unknown or expired secret_handle"
                    ),
                    nil
                )
            }

            let handleStrings = handles.map { $0.uuidString.lowercased() }
            let atStamp = Self.formatRFC3339UTC(Date())
            let client = self.egressClient
            let reqID = req.id

            // Stage 0: Resolve & verify the target card directly through Guard's Rust egress client
            // pinned strictly to Guard's verified workspace trust_chain head so status, requirements,
            // envelope.chain_head, envelope.body, content_sha256, action_hash, stance, title, and
            // WYSIWYS actionSummary are Guard-verified before Touch ID or signing.
            let verifiedCardResult = await Task.detached(priority: .userInitiated) {
                client.fetchVerifiedCard(
                    reqID: reqID,
                    workspaceID: wsID,
                    cardID: cardID,
                    expectedChainHead: chainHead,
                    buttonID: buttonID,
                    values: rawValues
                )
            }.value
            let verifiedCard: SteeryGuardEgressClient.VerifiedCardForAnswer
            switch verifiedCardResult {
            case .verified(let card):
                verifiedCard = card
            case .error(let errEnv):
                return (errEnv, nil)
            }

            if verifiedCard.actionHash != nil,
               verifiedCard.actionLevel == "member",
               signer.level != "member" {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "biometric member-level hardware signer is required for this card action"
                    ),
                    nil
                )
            }

            // Stage 1: Resolve secrets & WRK_e-seal EVERY answer field in Rust BEFORE Touch ID & signing.
            let sealReply = await Task.detached(priority: .userInitiated) {
                client.sealCardAnswer(
                    reqID: reqID,
                    workspaceID: wsID,
                    cardID: cardID,
                    signerID: signer.signerID.uuidString.lowercased(),
                    publicKey: signer.publicKeySec1Base64URL,
                    level: signer.level,
                    chainHead: chainHead,
                    at: atStamp,
                    contentSha256: verifiedCard.contentSha256,
                    stance: verifiedCard.stance,
                    actionHash: verifiedCard.actionHash,
                    values: rawValues,
                    payload: rawPayload,
                    secretHandles: handleStrings,
                    resolvedSecrets: resolvedSecrets
                )
            }.value
            guard sealReply.kind == .res,
                  let sealedAnswer = sealReply.body["answer"]?.objectValue,
                  var unsignedEnvelope = sealReply.body["envelope"]?.objectValue,
                  let signingMessage = sealReply.body["signing_message"]?.stringValue else {
                return (sealReply, nil)
            }

            // Stage 2a: Mandatory overlay-protected Guard TouchIDConfirmationController WYSIWYS prompt
            // showing Guard-verified card title, derived action body summary, and verified trust_chain head.
            let titleNote = verifiedCard.titleUnverifiedSealed ? " · sealed title unverified" : ""
            let approvalReq = GuardTouchIDApprovalRequest(
                kind: .cardAnswer,
                cardTitle: verifiedCard.title,
                requester: "SteeryUI",
                reason: "Sign card answer (\(verifiedCard.buttonLabel) · \(verifiedCard.stance)\(titleNote)).",
                exactCommand: verifiedCard.actionSummary,
                scope: "workspace:\(wsID.prefix(8)) card:\(cardID.prefix(8))",
                chainHeadWords: "chain:\(chainHead.prefix(16))"
            )
            let approvalOutcome = await self.touchID.requestApproval(approvalReq)
            switch approvalOutcome {
            case .approved:
                break
            case .busy:
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "another Guard interactive confirmation is already active"
                    ),
                    nil
                )
            case .cancelled:
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .biometricCancelled,
                        message: "card answer Touch ID cancelled"
                    ),
                    nil
                )
            case .failed(let msg):
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .biometricFailed,
                        message: "card answer Touch ID failed: \(msg)"
                    ),
                    nil
                )
            case .overlayTamperDetected(let hit):
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "overlay tamper detected above Guard Touch ID confirmation (owner=\(hit.ownerName), pid=\(hit.ownerPID))"
                    ),
                    nil
                )
            }

            // Stage 2b: Hardware Touch ID / Secure Enclave sign over the sealed answer's steery.trust.v1 message.
            guard sheetGate.tryAcquire(.hardwareSign) else {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "another Guard interactive confirmation is already active"
                    ),
                    nil
                )
            }
            let signReq = GuardCardAnswerSignRequest(
                workspaceID: wsID,
                cardID: cardID,
                cardTitle: verifiedCard.title,
                buttonID: verifiedCard.buttonID,
                buttonLabel: verifiedCard.buttonLabel,
                contentSha256: verifiedCard.contentSha256,
                stance: verifiedCard.stance,
                actionHash: verifiedCard.actionHash,
                actionSummary: verifiedCard.actionSummary,
                chainHeadHash: chainHead,
                fieldNames: rawValues.keys.sorted(),
                secretHandleCount: handles.count,
                inThread: inThread,
                signingMessage: signingMessage,
                sealedAnswer: sealedAnswer,
                unsignedEnvelope: unsignedEnvelope
            )
            let derSignature: String
            do {
                defer { sheetGate.release(.hardwareSign) }
                derSignature = try await signer.sign(signReq)
            } catch {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .biometricFailed,
                        message: "hardware card answer signing failed: \(error.localizedDescription)"
                    ),
                    nil
                )
            }

            unsignedEnvelope["signatures"] = .array([
                .object([
                    "key": .string(signer.publicKeySec1Base64URL),
                    "signature": .string(derSignature),
                ]),
            ])
            var answerPayload: [String: GuardJSONValue] = [
                "id": .string(cardID),
                "response": .object([
                    "answer": .object(sealedAnswer),
                    "envelope": .object(unsignedEnvelope),
                ]),
            ]
            if let inThread {
                answerPayload["in_thread"] = .bool(inThread)
            }

            // Stage 3: Rust re-verifies strict AnswerCard schema, WRK_e AEAD envelopes, workspace/card
            // binding, and P-256 ECDSA signature against verified chain / trusted signer key before HTTP egress.
            let reply = await Task.detached(priority: .userInitiated) {
                client.executeCardAnswer(
                    reqID: reqID,
                    workspaceID: wsID,
                    cardID: cardID,
                    payload: answerPayload
                )
            }.value
            if reply.kind == .res {
                for h in handles {
                    _ = vault.consume(handle: h)
                }
            }
            return (reply, nil)

        case .netCatalogCall:
            let handles = parseHandleUUIDs(req.body["secret_handles"])
            let resolvedSecrets: [String: String]
            do {
                resolvedSecrets = try takeVaultSecrets(for: handles)
            } catch let err as GuardErrorBody {
                return (
                    GuardWireEnvelope(id: req.id, kind: .err, op: .netCatalogCall, body: err.toJSONBody()),
                    nil
                )
            } catch {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .notFound,
                        message: "unknown or expired secret_handle"
                    ),
                    nil
                )
            }
            let client = self.egressClient
            let reqID = req.id
            let body = req.body
            let reply = await Task.detached(priority: .userInitiated) {
                client.executeCatalogCall(
                    role: .macUi,
                    reqID: reqID,
                    requestBody: body,
                    resolvedSecrets: resolvedSecrets
                )
            }.value
            return (reply, nil)

        case .osClipboardWrite:
            let text = req.body["text"]?.stringValue ?? ""
            let asSecret = req.body["as_secret"]?.boolValue ?? false
            let ok = pasteHotkey.writeClipboard(
                text: text,
                asSecret: asSecret,
                requireFrontmostPID: allowUnconfinedInDebug ? nil : peerPID
            )
            if ok {
                return (
                    GuardWireEnvelope(id: req.id, kind: .res, op: .osClipboardWrite, body: ["written": .bool(true)]),
                    nil
                )
            }
            return (
                GuardWireEnvelope.error(
                    id: req.id,
                    op: req.op,
                    code: .policyDenied,
                    message: "clipboard write denied (not frontmost or rate limited)"
                ),
                nil
            )

        case .osOpenUrl:
            guard let rawURL = req.body["url"]?.stringValue else {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .schemaViolation,
                        message: "os.open_url requires url"
                    ),
                    nil
                )
            }
            // ADV-BOX: Never derive `constructedByClosedBox` from untrusted peer `req.body["source"]`.
            // Every closed-box `os.open_url` is treated as closed-box-constructed unless Guard itself
            // verified exact canonical URL membership in Guard-decrypted payloads.
            let constructedByClosedBox = !urlPolicy.isGuardVerifiedURL(rawURL)
            switch await features.openURLOutcome(
                rawURL,
                strictMode: mode == .strictByok,
                constructedByClosedBox: constructedByClosedBox
            ) {
            case .opened:
                return (
                    GuardWireEnvelope(id: req.id, kind: .res, op: .osOpenUrl, body: ["opened": .bool(true)]),
                    nil
                )
            case .busy:
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "another Guard interactive confirmation is already active"
                    ),
                    nil
                )
            case .overlayTamperDetected(let hit):
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "overlay tamper detected above Guard URL Consent sheet (owner=\(hit.ownerName), pid=\(hit.ownerPID))"
                    ),
                    nil
                )
            case .cancelled, .denied:
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .unknownUrlCancelled,
                        message: "URL open declined or denied"
                    ),
                    nil
                )
            }

        case .osPickOpenFiles:
            guard !sheetGate.isBusy else {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "another Guard interactive confirmation is already active"
                    ),
                    nil
                )
            }
            let allowDirs = req.body["allow_directories"]?.boolValue ?? false
            let allowMulti = req.body["allows_multiple"]?.boolValue ?? false
            let prompt = req.body["prompt"]?.stringValue ?? "Choose"
            let picked = features.pickOpenFiles(allowDirectories: allowDirs, allowMultiple: allowMulti, prompt: prompt)
            let items: [GuardJSONValue] = picked.map { item in
                .object([
                    "id": .string(item.id.uuidString.lowercased()),
                    "filename": .string(item.filename),
                    "byte_size": .integer(item.byteSize),
                    "is_directory": .bool(item.isDirectory),
                ])
            }
            return (
                GuardWireEnvelope(id: req.id, kind: .res, op: .osPickOpenFiles, body: ["attachments": .array(items)]),
                nil
            )

        case .osAudioControl:
            let action = req.body["action"]?.stringValue ?? "stop"
            let muted = req.body["muted"]?.boolValue
            let level = req.body["level"]?.doubleValue
            let sessionLabel = req.body["field"]?.stringValue
            let state = features.applyAudioControl(action: action, muted: muted, level: level, sessionLabel: sessionLabel)
            return (
                GuardWireEnvelope(
                    id: req.id,
                    kind: .res,
                    op: .osAudioControl,
                    body: [
                        "recording": .bool(state.recording),
                        "muted": .bool(state.muted),
                        "level": .number(state.level),
                    ]
                ),
                nil
            )

        case .osGatherAndCalendar:
            let snap = features.captureGatherSnapshot()
            var body: [String: GuardJSONValue] = [
                "folder_ids": .array(snap.folderIDs.map { .string($0.uuidString.lowercased()) }),
            ]
            if let name = snap.frontmostAppName { body["frontmost_app_name"] = .string(name) }
            if let bid = snap.frontmostBundleID { body["frontmost_bundle_id"] = .string(bid) }
            return (
                GuardWireEnvelope(id: req.id, kind: .res, op: .osGatherAndCalendar, body: body),
                nil
            )

        case .osKvOp:
            let action = req.body["action"]?.stringValue ?? "get"
            let ns = req.body["namespace"]?.stringValue ?? "default"
            let key = "\(ns):\(req.body["key"]?.stringValue ?? "")"
            switch action {
            case "set":
                let val = req.body["value_base64"]?.stringValue ?? ""
                features.setKV(key: key, value: val)
                return (GuardWireEnvelope(id: req.id, kind: .res, op: .osKvOp, body: ["ok": .bool(true)]), nil)
            case "delete":
                let deleted = features.deleteKV(key: key)
                return (
                    GuardWireEnvelope(
                        id: req.id,
                        kind: .res,
                        op: .osKvOp,
                        body: ["ok": .bool(true), "deleted": .bool(deleted)]
                    ),
                    nil
                )
            default:
                let existing = features.getKV(key: key)
                var body: [String: GuardJSONValue] = ["found": .bool(existing != nil)]
                if let v = existing { body["value_base64"] = .string(v) }
                return (GuardWireEnvelope(id: req.id, kind: .res, op: .osKvOp, body: body), nil)
            }

        case .osOpenTerminal:
            guard let headHash = verifiedChainHeadHash, !headHash.isEmpty else {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "verified workspace trust_chain head required before opening Terminal"
                    ),
                    nil
                )
            }
            let cmd = req.body["command"]?.stringValue ?? ""
            let chainHeadWords = "chain:\(headHash.prefix(16))"
            let outcome = await features.openTerminalAfterTouchID(
                command: cmd,
                requester: "SteeryUI",
                chainHeadWords: chainHeadWords
            )
            switch outcome {
            case .approved:
                return (GuardWireEnvelope(id: req.id, kind: .res, op: .osOpenTerminal, body: ["approved": .bool(true)]), nil)
            case .busy:
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "another Guard interactive confirmation is already active"
                    ),
                    nil
                )
            case .overlayTamperDetected(let hit):
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .policyDenied,
                        message: "overlay tamper detected above Guard Touch ID confirmation (owner=\(hit.ownerName), pid=\(hit.ownerPID))"
                    ),
                    nil
                )
            case .failed(let msg):
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .biometricFailed,
                        message: "terminal launch Touch ID failed: \(msg)"
                    ),
                    nil
                )
            case .cancelled:
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .biometricCancelled,
                        message: "terminal launch not approved"
                    ),
                    nil
                )
            }

        case .osNotifyBadge:
            let count = req.body["unread_count"]?.intValue ?? 0
            NSApp.dockTile.badgeLabel = count > 0 ? "\(count)" : nil
            return (
                GuardWireEnvelope(id: req.id, kind: .res, op: .osNotifyBadge, body: ["ok": .bool(true)]),
                nil
            )

        case .webWindowOpen, .webWindowClose, .webSurfaceRender, .webSurfaceHover:
            return await forwardToWebHost(req)

        default:
            return (
                GuardWireEnvelope.error(
                    id: req.id,
                    op: req.op,
                    code: .policyDenied,
                    message: "op `\(req.op)` is not permitted or unsupported on mac_ui peer"
                ),
                nil
            )
        }
    }

    private func parseHandleUUIDs(_ value: GuardJSONValue?) -> [UUID] {
        guard let arr = value?.arrayValue else { return [] }
        return arr.compactMap { $0.stringValue.flatMap(UUID.init(uuidString:)) }
    }

    private func parseStrictHandleUUIDs(_ value: GuardJSONValue?) throws -> [UUID] {
        guard let value else { return [] }
        guard let arr = value.arrayValue else {
            throw GuardErrorBody(
                code: .schemaViolation,
                message: "secret_handles must be an array of UUID strings"
            )
        }
        var out: [UUID] = []
        out.reserveCapacity(arr.count)
        for item in arr {
            guard let s = item.stringValue, let uuid = UUID(uuidString: s) else {
                throw GuardErrorBody(
                    code: .schemaViolation,
                    message: "secret_handles contains malformed UUID"
                )
            }
            out.append(uuid)
        }
        return out
    }

    private static func formatRFC3339UTC(_ date: Date) -> String {
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        fmt.timeZone = TimeZone(secondsFromGMT: 0)
        return fmt.string(from: date)
    }

    /// Non-destructively snapshots all declared `secret_handles` from `vault` inside Guard RAM
    /// so Touch ID cancellation or signature failure never consumes vault secrets.
    private func snapshotVaultSecrets(for handles: [UUID]) throws -> [String: String] {
        guard !handles.isEmpty else { return [:] }
        vault.pruneExpired()
        var resolved: [String: String] = [:]
        for h in handles {
            guard let raw = vault.peek(handle: h) else {
                throw GuardErrorBody(
                    code: .notFound,
                    message: "unknown or expired secret_handle",
                    shown: "Secret handle expired. Re-enter the secret in Guard."
                )
            }
            resolved[h.uuidString.lowercased()] = raw
        }
        return resolved
    }

    /// Atomically consumes all declared `secret_handles` from `vault` inside Guard RAM so
    /// the Rust egress engine can seal them immediately into zeroizing buffers.
    private func takeVaultSecrets(for handles: [UUID]) throws -> [String: String] {
        guard !handles.isEmpty else { return [:] }
        vault.pruneExpired()
        var resolved: [String: String] = [:]
        for h in handles {
            guard let raw = vault.consume(handle: h) else {
                throw GuardErrorBody(
                    code: .notFound,
                    message: "unknown or expired secret_handle",
                    shown: "Secret handle expired. Re-enter the secret in Guard."
                )
            }
            resolved[h.uuidString.lowercased()] = raw
        }
        return resolved
    }

    /// Forwards a `web.*` request to `SteeryWebHost` strictly off `@MainActor` with bounded
    /// `SO_RCVTIMEO`/`SO_SNDTIMEO` deadlines so slow or wedged WebHost IPC never freezes the UI host.
    private func forwardToWebHost(_ req: GuardWireEnvelope) async -> (GuardWireEnvelope, Int32?) {
        guard let webSock = webHostSocketPath, !webSock.isEmpty else {
            return (
                GuardWireEnvelope.error(
                    id: req.id,
                    op: req.op,
                    code: .offline,
                    message: "SteeryWebHost socket not configured"
                ),
                nil
            )
        }
        let timeoutMs = Int(req.deadlineMs ?? UInt32(Self.defaultWebHostDeadlineMs))
        return await Task.detached(priority: .userInitiated) {
            do {
                let fd = try GuardIpcTransport.connectUnixSocket(path: webSock)
                defer { Darwin.close(fd) }
                try GuardIpcTransport.setSocketTimeouts(fd: fd, timeoutMs: timeoutMs)
                try GuardIpcTransport.sendEnvelope(fd: fd, envelope: req)
                let (reply, attachedFD) = try GuardIpcTransport.recvEnvelope(fd: fd)
                return (reply, attachedFD)
            } catch {
                return (
                    GuardWireEnvelope.error(
                        id: req.id,
                        op: req.op,
                        code: .offline,
                        message: "SteeryWebHost unavailable: \(error)"
                    ),
                    nil
                )
            }
        }.value
    }

    /// Validates that a peer's kernel-attested effective UID matches this Guard daemon's UID/EUID.
    public static func validatePeerUID(
        _ peerUID: uid_t,
        expectedUID: uid_t = Darwin.getuid(),
        expectedEUID: uid_t = Darwin.geteuid()
    ) throws {
        try GuardIpcTransport.validatePeerUID(
            peerUID,
            expectedUID: expectedUID,
            expectedEUID: expectedEUID
        )
    }

    /// Verifies external kernel confinement, same-user UID, and pinned executable/SecCode identity
    /// of a connected `SteeryUI` peer atomically via `LOCAL_PEERCRED` + `LOCAL_PEERTOKEN`
    /// (`audit_token_t`) + Rust `steery_guard_verify_peer_socket_confinement_json`
    /// (never trusting self-reported health!).
    public func verifyPeerAndBuildReadyEnvelope(
        peerFD: Int32,
        allowUnconfinedInDebug: Bool = false
    ) throws -> (pid: UInt32, ready: GuardWireEnvelope) {
        let peerUID = try GuardIpcTransport.peerEffectiveUID(of: peerFD)
        try Self.validatePeerUID(peerUID)

        let pid = try GuardIpcTransport.peerPID(of: peerFD)
        let conf = try SteeryGuardCoreFFI.verifyPeerSocketConfinement(
            peerFD: peerFD,
            allowedPeers: allowedPeerPins
        )
        let allowUnconfined: Bool
        #if DEBUG
        allowUnconfined = allowUnconfinedInDebug
        #else
        allowUnconfined = false
        #endif
        let fullyVerified = conf.ok
            && conf.networkBlockedByKernel == true
            && conf.confinementVerified == true
            && conf.peerIdentityVerified == true
            && conf.pid == pid
        if !fullyVerified && !allowUnconfined {
            throw GuardTransportError.invalidEnvelope(
                conf.error ?? "peer PID \(pid) failed external kernel confinement or identity check"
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
            self.pasteHotkey.removeObservedPeer(pid: pid)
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
        serving = false
        uiMonitorSource?.cancel()
        uiMonitorSource = nil
        pasteHotkey.stop()
        for conn in activePeers.values {
            conn.close()
        }
        activePeers.removeAll()
        activePeerPIDs.removeAll()
        if listenFD >= 0 {
            _ = Darwin.shutdown(listenFD, SHUT_RDWR)
            Darwin.close(listenFD)
            listenFD = -1
            let identity = boundSocketIdentity
            boundSocketIdentity = nil
            GuardIpcTransport.safeUnlinkOwnedSocket(
                path: socketPath,
                expectedDev: identity?.dev,
                expectedIno: identity?.ino
            )
        }
    }
}

private final class HandshakeResultBox: @unchecked Sendable {
    private let lock = NSLock()
    private var pid: UInt32 = 0
    private var ready: GuardWireEnvelope?
    private var error: String?

    func setSuccess(pid: UInt32, ready: GuardWireEnvelope) {
        lock.withLock {
            self.pid = pid
            self.ready = ready
        }
    }

    func setError(_ message: String) {
        lock.withLock {
            self.error = message
        }
    }

    func take() -> (UInt32, GuardWireEnvelope?, String?) {
        lock.withLock { (pid, ready, error) }
    }
}
#endif
