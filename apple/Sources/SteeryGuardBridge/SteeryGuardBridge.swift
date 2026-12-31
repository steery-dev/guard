import CryptoKit
import CSteeryGuardCore
import Foundation
@_exported import SteeryGuardIPC

public extension GuardTouchIDApprovalRequest {
    /// Canonical single-line reason repeated inside Apple's `LAContext.localizedReason`,
    /// sanitized by Rust `steery-guard-core` against RTL bidi overrides & control chars.
    var sanitizedLocalizedReason: String {
        let raw = "\(cardTitle) — \(exactCommand) (\(scope))"
        return SteeryGuardCoreFFI.sanitizeBiometricReason(raw, maxChars: 140)
    }
}

/// Swift 6 bridge over the single Rust `steery-guard-core` library (PolyForm Shield 1.0.0).
/// macOS, Linux, and iOS share ONE trust-chain, update-verification, confinement, and text-sanitization core.
public enum SteeryGuardCoreFFI {
    public struct ChainVerificationResult: Decodable, Sendable, Equatable {
        public let ok: Bool
        public let workspaceId: String?
        public let genesisHash: String?
        public let headHash: String?
        public let liveKeyCount: Int?
        public let error: String?

        enum CodingKeys: String, CodingKey {
            case ok
            case workspaceId = "workspace_id"
            case genesisHash = "genesis_hash"
            case headHash = "head_hash"
            case liveKeyCount = "live_key_count"
            case error
        }
    }

    public struct PeerConfinementResult: Decodable, Sendable, Equatable {
        public let ok: Bool
        public let pid: UInt32?
        public let networkBlockedByKernel: Bool?
        public let confinementVerified: Bool?
        public let peerIdentityVerified: Bool?
        public let peerExecutablePath: String?
        public let detail: String?
        public let error: String?

        enum CodingKeys: String, CodingKey {
            case ok
            case pid
            case networkBlockedByKernel = "network_blocked_by_kernel"
            case confinementVerified = "confinement_verified"
            case peerIdentityVerified = "peer_identity_verified"
            case peerExecutablePath = "peer_executable_path"
            case detail
            case error
        }
    }

    /// Cryptographic / OS-verified peer identity pin passed to Rust
    /// `steery_guard_verify_peer_socket_confinement_json`.
    public enum PeerIdentityPin: Encodable, Sendable, Equatable {
        case pathAndSha256(path: String, sha256Hex: String)
        case macTeamAndIdentifier(teamID: String, signingIdentifier: String, path: String? = nil)

        private enum CodingKeys: String, CodingKey {
            case kind
            case path
            case sha256Hex = "sha256_hex"
            case teamID = "team_id"
            case signingIdentifier = "signing_identifier"
        }

        public func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            switch self {
            case .pathAndSha256(let path, let sha256Hex):
                try container.encode("path_and_sha256", forKey: .kind)
                try container.encode(path, forKey: .path)
                try container.encode(sha256Hex, forKey: .sha256Hex)
            case .macTeamAndIdentifier(let teamID, let signingIdentifier, let path):
                try container.encode("mac_team_and_identifier", forKey: .kind)
                try container.encode(teamID, forKey: .teamID)
                try container.encode(signingIdentifier, forKey: .signingIdentifier)
                try container.encodeIfPresent(path, forKey: .path)
            }
        }

        /// Builds a canonical `pathAndSha256` pin from an existing regular binary on disk.
        public static func forBinary(atPath path: String) throws -> PeerIdentityPin {
            let resolved = URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL
            let data = try Data(contentsOf: resolved)
            let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            return .pathAndSha256(path: resolved.path, sha256Hex: digest)
        }
    }

    public enum BridgeError: Error, Sendable {
        case invalidJSONResponse(String)
    }

    public static func verifyChain(
        entriesJSON: String,
        expectedWorkspaceID: String,
        pinnedGenesis: String? = nil,
        pinnedHead: String? = nil
    ) throws -> ChainVerificationResult {
        let rawJSON = entriesJSON.withCString { entriesPtr in
            expectedWorkspaceID.withCString { wsPtr in
                withOptionalCString(pinnedGenesis) { genPtr in
                    withOptionalCString(pinnedHead) { headPtr in
                        takeOwnedString(steery_guard_verify_chain_json(entriesPtr, wsPtr, genPtr, headPtr))
                    }
                }
            }
        }
        return try decode(ChainVerificationResult.self, from: rawJSON)
    }

    public static func verifyUpdateRawJSON(
        manifestJSON: String,
        rootsJSON: String,
        binaryBytesB64: String,
        installedSeq: UInt64,
        manualApproval: Bool
    ) -> String {
        manifestJSON.withCString { mPtr in
            rootsJSON.withCString { rPtr in
                binaryBytesB64.withCString { binPtr in
                    takeOwnedString(
                        steery_guard_verify_update_json(
                            mPtr,
                            rPtr,
                            binPtr,
                            installedSeq,
                            manualApproval
                        )
                    )
                }
            }
        }
    }

    public static func sanitizeBiometricReason(_ input: String, maxChars: Int = 120) -> String {
        input.withCString { ptr in
            takeOwnedString(steery_guard_sanitize_biometric_reason(ptr, max(0, maxChars)))
        }
    }

    public static func stripTerminalEscapes(_ input: String) -> String {
        input.withCString { ptr in
            takeOwnedString(steery_guard_strip_terminal_escapes(ptr))
        }
    }

    public static func verifyPeerSocketConfinement(
        peerFD: Int32,
        allowedPeers: [PeerIdentityPin]
    ) throws -> PeerConfinementResult {
        let encoded = try JSONEncoder().encode(allowedPeers)
        guard let pinsJSON = String(data: encoded, encoding: .utf8) else {
            throw BridgeError.invalidJSONResponse("failed to encode allowed peer pins")
        }
        let rawJSON = pinsJSON.withCString { pinsPtr in
            takeOwnedString(steery_guard_verify_peer_socket_confinement_json(peerFD, pinsPtr))
        }
        return try decode(PeerConfinementResult.self, from: rawJSON)
    }

    private static func takeOwnedString(_ ptr: UnsafeMutablePointer<CChar>?) -> String {
        guard let ptr else { return "" }
        defer { steery_guard_string_free(ptr) }
        return String(cString: ptr)
    }

    private static func withOptionalCString<R>(
        _ value: String?,
        _ body: (UnsafePointer<CChar>?) -> R
    ) -> R {
        if let value {
            return value.withCString { body($0) }
        }
        return body(nil)
    }

    private static func decode<T: Decodable>(_ type: T.Type, from rawJSON: String) throws -> T {
        guard let data = rawJSON.data(using: .utf8) else {
            throw BridgeError.invalidJSONResponse(rawJSON)
        }
        return try JSONDecoder().decode(T.self, from: data)
    }
}

/// Thread-safe Swift wrapper over Rust `steery-guard-core::egress::GuardEgressGate`.
/// Enforces the single shared `CatalogOpId` allowlist, role/audience/plain-field checks,
/// AES-256-GCM ZK sealing, hardware-signed `cards.answer` validation, hardened HTTP/HTTPS
/// transport, and response secret scrubbing without any raw Swift `URLSession`.
public final class SteeryGuardEgressClient: @unchecked Sendable {
    private let lock = NSLock()
    private var rawHandle: OpaquePointer?

    public init(mode: GuardMode) {
        self.rawHandle = steery_guard_egress_new(mode == .strictByok)
    }

    deinit {
        lock.lock()
        let h = rawHandle
        rawHandle = nil
        lock.unlock()
        if let h {
            steery_guard_egress_free(h)
        }
    }

    public func setUpstream(baseURL: URL?, bearerToken: String?) {
        lock.withLock {
            guard let h = rawHandle else { return }
            let urlStr = baseURL?.absoluteString
            _ = withOptionalCString(urlStr) { uPtr in
                withOptionalCString(bearerToken) { bPtr in
                    takeOwnedString(steery_guard_egress_set_upstream(h, uPtr, bPtr))
                }
            }
        }
    }

    @discardableResult
    public func setRootKey(base64URL: String?, epoch: UInt64) -> Bool {
        lock.withLock {
            guard let h = rawHandle else { return false }
            let out = withOptionalCString(base64URL) { kPtr in
                takeOwnedString(steery_guard_egress_set_root_key(h, kPtr, epoch))
            }
            return out.contains("\"ok\":true")
        }
    }

    @discardableResult
    public func setTrustedSignerKey(base64URL: String?) -> Bool {
        lock.withLock {
            guard let h = rawHandle else { return false }
            let out = withOptionalCString(base64URL) { kPtr in
                takeOwnedString(steery_guard_egress_set_trusted_signer_key(h, kPtr))
            }
            return out.contains("\"ok\":true")
        }
    }

    public func setVerifiedChain(
        entriesJSON: String,
        expectedWorkspaceID: String,
        pinnedGenesis: String? = nil,
        pinnedHead: String? = nil
    ) throws -> SteeryGuardCoreFFI.ChainVerificationResult {
        let out: String = lock.withLock {
            guard let h = rawHandle else { return "{\"ok\":false,\"error\":\"egress handle is null\"}" }
            return entriesJSON.withCString { ePtr in
                expectedWorkspaceID.withCString { wPtr in
                    withOptionalCString(pinnedGenesis) { gPtr in
                        withOptionalCString(pinnedHead) { hPtr in
                            takeOwnedString(
                                steery_guard_egress_set_verified_chain_json(h, ePtr, wPtr, gPtr, hPtr)
                            )
                        }
                    }
                }
            }
        }
        guard let data = out.data(using: .utf8) else {
            return SteeryGuardCoreFFI.ChainVerificationResult(
                ok: false,
                workspaceId: nil,
                genesisHash: nil,
                headHash: nil,
                liveKeyCount: nil,
                error: "invalid UTF-8 from Rust chain verifier"
            )
        }
        return try JSONDecoder().decode(SteeryGuardCoreFFI.ChainVerificationResult.self, from: data)
    }

    /// Guard-verified card metadata and cryptographically derived hashes returned by
    /// Rust `steery_guard_egress_fetch_verified_card_json` directly from `/v1/ops/cards.get`.
    public struct VerifiedCardForAnswer: Decodable, Sendable, Equatable {
        public let workspaceID: String
        public let cardID: String
        public let title: String
        public let titleUnverifiedSealed: Bool
        public let buttonID: String
        public let buttonLabel: String
        public let contentSha256: String
        public let stance: String
        public let actionHash: String?
        public let actionKind: String?
        public let actionLevel: String?
        public let actionSummary: String

        enum CodingKeys: String, CodingKey {
            case workspaceID = "workspace_id"
            case cardID = "card_id"
            case title
            case titleUnverifiedSealed = "title_unverified_sealed"
            case buttonID = "button_id"
            case buttonLabel = "button_label"
            case contentSha256 = "content_sha256"
            case stance
            case actionHash = "action_hash"
            case actionKind = "action_kind"
            case actionLevel = "action_level"
            case actionSummary = "action_summary"
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            workspaceID = try c.decode(String.self, forKey: .workspaceID)
            cardID = try c.decode(String.self, forKey: .cardID)
            title = try c.decode(String.self, forKey: .title)
            titleUnverifiedSealed = try c.decodeIfPresent(Bool.self, forKey: .titleUnverifiedSealed) ?? false
            buttonID = try c.decode(String.self, forKey: .buttonID)
            buttonLabel = try c.decode(String.self, forKey: .buttonLabel)
            contentSha256 = try c.decode(String.self, forKey: .contentSha256)
            stance = try c.decode(String.self, forKey: .stance)
            actionHash = try c.decodeIfPresent(String.self, forKey: .actionHash)
            actionKind = try c.decodeIfPresent(String.self, forKey: .actionKind)
            actionLevel = try c.decodeIfPresent(String.self, forKey: .actionLevel)
            actionSummary = try c.decode(String.self, forKey: .actionSummary)
        }
    }

    public enum VerifiedCardFetchResult: Sendable {
        case verified(VerifiedCardForAnswer)
        case error(GuardWireEnvelope)
    }

    public func fetchVerifiedCard(
        reqID: UInt64,
        workspaceID: String,
        cardID: String,
        expectedChainHead: String,
        buttonID: String,
        values: [String: GuardJSONValue]
    ) -> VerifiedCardFetchResult {
        let reqObj: [String: GuardJSONValue] = [
            "workspace_id": .string(workspaceID),
            "card_id": .string(cardID),
            "expected_chain_head": .string(expectedChainHead),
            "button_id": .string(buttonID),
            "values": .object(values),
        ]
        guard let reqData = try? JSONEncoder().encode(reqObj),
              let reqJSON = String(data: reqData, encoding: .utf8) else {
            return .error(GuardWireEnvelope.error(
                id: reqID,
                op: GuardIpcOp.trustRequestCardAnswer.rawValue,
                code: .schemaViolation,
                message: "failed to encode fetch verified card request"
            ))
        }
        let rawReply: String = lock.withLock {
            guard let h = rawHandle else { return "" }
            return reqJSON.withCString { reqPtr in
                takeOwnedString(
                    steery_guard_egress_fetch_verified_card_json(h, reqID, reqPtr)
                )
            }
        }
        let env = decodeEnvelope(rawReply, reqID: reqID, fallbackOp: GuardIpcOp.trustRequestCardAnswer.rawValue)
        guard env.kind == .res,
              let cardValue = env.body["card"],
              let cardData = try? JSONEncoder().encode(cardValue),
              let verified = try? JSONDecoder().decode(VerifiedCardForAnswer.self, from: cardData) else {
            return .error(env.kind == .err ? env : GuardWireEnvelope.error(
                id: reqID,
                op: GuardIpcOp.trustRequestCardAnswer.rawValue,
                code: .upstream,
                message: "Rust egress engine returned malformed verified card"
            ))
        }
        return .verified(verified)
    }

    public func sealCardAnswer(
        reqID: UInt64,
        workspaceID: String,
        cardID: String,
        signerID: String,
        publicKey: String,
        level: String,
        chainHead: String,
        at: String,
        contentSha256: String,
        stance: String,
        actionHash: String? = nil,
        values: [String: GuardJSONValue],
        payload: GuardJSONValue? = nil,
        secretHandles: [String] = [],
        resolvedSecrets: [String: String] = [:]
    ) -> GuardWireEnvelope {
        var reqObj: [String: GuardJSONValue] = [
            "workspace_id": .string(workspaceID),
            "card_id": .string(cardID),
            "signer_id": .string(signerID),
            "public_key": .string(publicKey),
            "level": .string(level),
            "chain_head": .string(chainHead),
            "at": .string(at),
            "content_sha256": .string(contentSha256),
            "stance": .string(stance),
            "values": .object(values),
            "secret_handles": .array(secretHandles.map { .string($0) }),
        ]
        if let actionHash {
            reqObj["action_hash"] = .string(actionHash)
        }
        if let payload {
            reqObj["payload"] = payload
        }
        guard let reqData = try? JSONEncoder().encode(reqObj),
              let reqJSON = String(data: reqData, encoding: .utf8) else {
            return GuardWireEnvelope.error(
                id: reqID,
                op: GuardIpcOp.trustRequestCardAnswer.rawValue,
                code: .schemaViolation,
                message: "failed to encode seal card answer request"
            )
        }
        let secretsJSON: String?
        if resolvedSecrets.isEmpty {
            secretsJSON = nil
        } else if let sData = try? JSONEncoder().encode(resolvedSecrets),
                  let sStr = String(data: sData, encoding: .utf8) {
            secretsJSON = sStr
        } else {
            return GuardWireEnvelope.error(
                id: reqID,
                op: GuardIpcOp.trustRequestCardAnswer.rawValue,
                code: .schemaViolation,
                message: "failed to encode resolved secrets"
            )
        }

        let rawReply: String = lock.withLock {
            guard let h = rawHandle else { return "" }
            return reqJSON.withCString { reqPtr in
                withOptionalCString(secretsJSON) { secPtr in
                    takeOwnedString(
                        steery_guard_egress_seal_card_answer_json(h, reqID, reqPtr, secPtr)
                    )
                }
            }
        }
        return decodeEnvelope(rawReply, reqID: reqID, fallbackOp: GuardIpcOp.trustRequestCardAnswer.rawValue)
    }

    public func executeCatalogCall(
        role: GuardTargetRole,
        reqID: UInt64,
        requestBody: [String: GuardJSONValue],
        resolvedSecrets: [String: String] = [:]
    ) -> GuardWireEnvelope {
        guard let reqData = try? JSONEncoder().encode(requestBody),
              let reqJSON = String(data: reqData, encoding: .utf8) else {
            return GuardWireEnvelope.error(
                id: reqID,
                op: GuardIpcOp.netCatalogCall.rawValue,
                code: .schemaViolation,
                message: "failed to encode net.catalog_call request"
            )
        }
        let secretsJSON: String?
        if resolvedSecrets.isEmpty {
            secretsJSON = nil
        } else if let sData = try? JSONEncoder().encode(resolvedSecrets),
                  let sStr = String(data: sData, encoding: .utf8) {
            secretsJSON = sStr
        } else {
            return GuardWireEnvelope.error(
                id: reqID,
                op: GuardIpcOp.netCatalogCall.rawValue,
                code: .schemaViolation,
                message: "failed to encode resolved secrets"
            )
        }

        let rawReply: String = lock.withLock {
            guard let h = rawHandle else {
                return ""
            }
            return role.rawValue.withCString { rolePtr in
                reqJSON.withCString { reqPtr in
                    withOptionalCString(secretsJSON) { secPtr in
                        takeOwnedString(
                            steery_guard_egress_execute_catalog_json(h, rolePtr, reqID, reqPtr, secPtr)
                        )
                    }
                }
            }
        }
        return decodeEnvelope(rawReply, reqID: reqID, fallbackOp: GuardIpcOp.netCatalogCall.rawValue)
    }

    public func executeCardAnswer(
        reqID: UInt64,
        workspaceID: String,
        cardID: String,
        payload: [String: GuardJSONValue]
    ) -> GuardWireEnvelope {
        let reqObj: [String: GuardJSONValue] = [
            "workspace_id": .string(workspaceID),
            "card_id": .string(cardID),
            "payload": .object(payload),
        ]
        guard let reqData = try? JSONEncoder().encode(reqObj),
              let reqJSON = String(data: reqData, encoding: .utf8) else {
            return GuardWireEnvelope.error(
                id: reqID,
                op: GuardIpcOp.trustRequestCardAnswer.rawValue,
                code: .schemaViolation,
                message: "failed to encode card answer request"
            )
        }

        let rawReply: String = lock.withLock {
            guard let h = rawHandle else {
                return ""
            }
            return reqJSON.withCString { reqPtr in
                takeOwnedString(
                    steery_guard_egress_execute_card_answer_json(h, reqID, reqPtr, nil)
                )
            }
        }
        return decodeEnvelope(rawReply, reqID: reqID, fallbackOp: GuardIpcOp.trustRequestCardAnswer.rawValue)
    }

    public func scrubResponseJSON(_ responseJSON: String) -> String {
        lock.withLock {
            guard let h = rawHandle else { return responseJSON }
            return responseJSON.withCString { ptr in
                takeOwnedString(steery_guard_egress_scrub_response_json(h, ptr))
            }
        }
    }

    private func decodeEnvelope(_ raw: String, reqID: UInt64, fallbackOp: String) -> GuardWireEnvelope {
        if let data = raw.data(using: .utf8),
           let env = try? JSONDecoder().decode(GuardWireEnvelope.self, from: data) {
            return env
        }
        return GuardWireEnvelope.error(
            id: reqID,
            op: fallbackOp,
            code: .upstream,
            message: "Rust egress engine returned invalid response"
        )
    }

    private func takeOwnedString(_ ptr: UnsafeMutablePointer<CChar>?) -> String {
        guard let ptr else { return "" }
        defer { steery_guard_string_free(ptr) }
        return String(cString: ptr)
    }

    private func withOptionalCString<R>(
        _ value: String?,
        _ body: (UnsafePointer<CChar>?) -> R
    ) -> R {
        if let value {
            return value.withCString { body($0) }
        }
        return body(nil)
    }
}
