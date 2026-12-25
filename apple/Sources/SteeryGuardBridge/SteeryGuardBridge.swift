import CSteeryGuardCore
import Foundation

/// Swift 6 bridge over the single Rust `steery-guard-core` library (PolyForm Shield 1.0.0).
/// macOS, Linux, and iOS share ONE trust-chain, update-verification, confinement, and text-sanitization core.
public enum SteeryGuardCoreFFI {
    public struct ChainVerificationResult: Decodable, Sendable, Equatable {
        public let ok: Bool
        public let workspaceId: String?
        public let genesisHash: String?
        public let headHash: String?
        public let allowSelfBuiltDevices: Bool?
        public let liveKeyCount: Int?
        public let error: String?

        enum CodingKeys: String, CodingKey {
            case ok
            case workspaceId = "workspace_id"
            case genesisHash = "genesis_hash"
            case headHash = "head_hash"
            case allowSelfBuiltDevices = "allow_self_built_devices"
            case liveKeyCount = "live_key_count"
            case error
        }
    }

    public struct PeerConfinementResult: Decodable, Sendable, Equatable {
        public let ok: Bool
        public let pid: UInt32?
        public let networkBlockedByKernel: Bool?
        public let detail: String?
        public let error: String?

        enum CodingKeys: String, CodingKey {
            case ok
            case pid
            case networkBlockedByKernel = "network_blocked_by_kernel"
            case detail
            case error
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

    public static func verifyPeerConfinement(pid: UInt32) throws -> PeerConfinementResult {
        let rawJSON = takeOwnedString(steery_guard_verify_peer_confinement_json(pid))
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
