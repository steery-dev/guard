import Foundation

/// Protocol version matching `crates/steery-guard-ipc` (`steery-guard-ipc/v1`).
public let guardProtocolVersion: UInt8 = 1

/// Maximum control frame size in bytes (64 KiB) to prevent typing/hover head-of-line blocking.
public let guardMaxControlFrameBytes: Int = 65_536

public enum GuardFrameKind: String, Codable, Sendable {
    case req
    case res
    case evt
    case chunk
    case end
    case cancel
    case err
}

public enum GuardMode: String, Codable, Sendable {
    case `default` = "default"
    case strictByok = "strict_byok"
}

public enum GuardTargetRole: String, Codable, Sendable {
    case macUi = "mac_ui"
    case rustEngine = "rust_engine"
}

public enum GuardSandboxMode: String, Codable, Sendable {
    case macosSeatbeltGui = "macos_seatbelt_gui"
    case macosSeatbeltHeadless = "macos_seatbelt_headless"
    case linuxNamespaceLandlockSeccomp = "linux_namespace_landlock_seccomp"
    case debugInProcess = "debug_in_process"
}

public enum GuardErrorCode: String, Codable, Sendable {
    case policyDenied = "POLICY_DENIED"
    case gestureRequired = "GESTURE_REQUIRED"
    case unknownUrlCancelled = "UNKNOWN_URL_CANCELLED"
    case biometricCancelled = "BIOMETRIC_CANCELLED"
    case biometricFailed = "BIOMETRIC_FAILED"
    case undecryptable = "UNDECRYPTABLE"
    case byokBlocksHostedJudge = "BYOK_BLOCKS_HOSTED_JUDGE"
    case schemaViolation = "SCHEMA_VIOLATION"
    case quotaExceeded = "QUOTA_EXCEEDED"
    case sandboxSelfTestFailed = "SANDBOX_SELF_TEST_FAILED"
    case offline = "OFFLINE"
    case rateLimited = "RATE_LIMITED"
    case cancelled = "CANCELLED"
    case timeout = "TIMEOUT"
    case notFound = "NOT_FOUND"
    case upstream = "UPSTREAM"
}

public struct GuardErrorBody: Codable, Sendable, Equatable, Error {
    public let code: GuardErrorCode
    public let message: String
    public let detail: String?
    public let shown: String?
    public let retryable: Bool

    public init(
        code: GuardErrorCode,
        message: String,
        detail: String? = nil,
        shown: String? = nil,
        retryable: Bool = false
    ) {
        self.code = code
        self.message = message
        self.detail = detail
        self.shown = shown
        self.retryable = retryable
    }

    public func toJSONBody() -> [String: GuardJSONValue] {
        var out: [String: GuardJSONValue] = [
            "code": .string(code.rawValue),
            "message": .string(message),
            "retryable": .bool(retryable),
        ]
        if let detail { out["detail"] = .string(detail) }
        if let shown { out["shown"] = .string(shown) }
        return out
    }

    public static func from(body: [String: GuardJSONValue]) -> GuardErrorBody {
        let code = body["code"]?.stringValue.flatMap(GuardErrorCode.init(rawValue:)) ?? .upstream
        let message = body["message"]?.stringValue ?? "Guard IPC request failed."
        let detail = body["detail"]?.stringValue
        let shown = body["shown"]?.stringValue
        let retryable = body["retryable"]?.boolValue ?? false
        return GuardErrorBody(code: code, message: message, detail: detail, shown: shown, retryable: retryable)
    }
}

public struct GuardWireEnvelope: Codable, Sendable {
    public let v: UInt8
    public let id: UInt64
    public let kind: GuardFrameKind
    public let deadlineMs: UInt32?
    public let op: String
    public let body: [String: GuardJSONValue]

    enum CodingKeys: String, CodingKey {
        case v, id, kind
        case deadlineMs = "deadline_ms"
        case op, body
    }

    public init(
        id: UInt64,
        kind: GuardFrameKind,
        op: GuardIpcOp,
        deadlineMs: UInt32? = nil,
        body: [String: GuardJSONValue] = [:]
    ) {
        self.v = guardProtocolVersion
        self.id = id
        self.kind = kind
        self.deadlineMs = deadlineMs
        self.op = op.rawValue
        self.body = body
    }

    public init(
        id: UInt64,
        kind: GuardFrameKind,
        opRaw: String,
        deadlineMs: UInt32? = nil,
        body: [String: GuardJSONValue] = [:]
    ) {
        self.v = guardProtocolVersion
        self.id = id
        self.kind = kind
        self.deadlineMs = deadlineMs
        self.op = opRaw
        self.body = body
    }

    public static func error(
        id: UInt64,
        op: String,
        code: GuardErrorCode,
        message: String,
        detail: String? = nil,
        shown: String? = nil,
        retryable: Bool = false
    ) -> GuardWireEnvelope {
        let err = GuardErrorBody(
            code: code,
            message: message,
            detail: detail,
            shown: shown ?? message,
            retryable: retryable
        )
        return GuardWireEnvelope(id: id, kind: .err, opRaw: op, body: err.toJSONBody())
    }
}

/// Strictly typed JSON value for closed IPC payloads.
public enum GuardJSONValue: Codable, Sendable, Equatable {
    case string(String)
    case number(Double)
    case integer(Int64)
    case bool(Bool)
    case array([GuardJSONValue])
    case object([String: GuardJSONValue])
    case null

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let b = try? container.decode(Bool.self) {
            self = .bool(b)
        } else if let i = try? container.decode(Int64.self) {
            self = .integer(i)
        } else if let d = try? container.decode(Double.self) {
            self = .number(d)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else if let arr = try? container.decode([GuardJSONValue].self) {
            self = .array(arr)
        } else if let obj = try? container.decode([String: GuardJSONValue].self) {
            self = .object(obj)
        } else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Unsupported JSON value")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let s): try container.encode(s)
        case .number(let d): try container.encode(d)
        case .integer(let i): try container.encode(i)
        case .bool(let b): try container.encode(b)
        case .array(let a): try container.encode(a)
        case .object(let o): try container.encode(o)
        case .null: try container.encodeNil()
        }
    }

    public static func from(jsonObject: Any) -> GuardJSONValue {
        if jsonObject is NSNull { return .null }
        if let s = jsonObject as? String { return .string(s) }
        if let n = jsonObject as? NSNumber {
            if CFGetTypeID(n) == CFBooleanGetTypeID() {
                return .bool(n.boolValue)
            }
            let d = n.doubleValue
            if d.rounded(.towardZero) == d,
               d >= Double(Int64.min), d < Double(Int64.max) {
                return .integer(n.int64Value)
            }
            return .number(d)
        }
        if let arr = jsonObject as? [Any] {
            return .array(arr.map { from(jsonObject: $0) })
        }
        if let dict = jsonObject as? [String: Any] {
            return .object(dict.mapValues { from(jsonObject: $0) })
        }
        return .null
    }

    public func toJSONObject() -> Any {
        switch self {
        case .string(let s): return s
        case .number(let d): return d
        case .integer(let i): return i
        case .bool(let b): return b
        case .array(let a): return a.map { $0.toJSONObject() }
        case .object(let o): return o.mapValues { $0.toJSONObject() }
        case .null: return NSNull()
        }
    }

    public var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    public var boolValue: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }

    public var intValue: Int64? {
        if case .integer(let i) = self { return i }
        if case .number(let d) = self { return Int64(d) }
        return nil
    }

    public var doubleValue: Double? {
        if case .number(let d) = self { return d }
        if case .integer(let i) = self { return Double(i) }
        return nil
    }

    public var arrayValue: [GuardJSONValue]? {
        if case .array(let a) = self { return a }
        return nil
    }

    public var objectValue: [String: GuardJSONValue]? {
        if case .object(let o) = self { return o }
        return nil
    }
}

public struct GuardReadyConfig: Codable, Sendable, Equatable {
    public let mode: GuardMode
    public let tz: String
    public let locale: String
    public let languages: [String]
    public let theme: String
    public let guardVersion: String
    public let savedOpenWindows: [GuardSavedWindow]

    enum CodingKeys: String, CodingKey {
        case mode, tz, locale, languages, theme
        case guardVersion = "guard_version"
        case savedOpenWindows = "saved_open_windows"
    }

    public init(
        mode: GuardMode,
        tz: String,
        locale: String,
        languages: [String],
        theme: String,
        guardVersion: String,
        savedOpenWindows: [GuardSavedWindow] = []
    ) {
        self.mode = mode
        self.tz = tz
        self.locale = locale
        self.languages = languages
        self.theme = theme
        self.guardVersion = guardVersion
        self.savedOpenWindows = savedOpenWindows
    }
}

public struct GuardSavedWindow: Codable, Sendable, Equatable {
    public let sceneID: String
    public let payloadJSON: String
    public let x: Double
    public let y: Double
    public let width: Double
    public let height: Double

    public init(sceneID: String, payloadJSON: String, x: Double, y: Double, width: Double, height: Double) {
        self.sceneID = sceneID
        self.payloadJSON = payloadJSON
        self.x = x
        self.y = y
        self.width = width
        self.height = height
    }
}

/// Canonical approval payload displayed in Guard's overlay-proof non-activating Touch ID panel.
public struct GuardTouchIDApprovalRequest: Codable, Sendable, Equatable {
    public enum ActionKind: String, Codable, Sendable {
        case goSign = "go_sign"
        case entryCosign = "entry_cosign"
        case cardAnswer = "card_answer"
        case onboardSign = "onboard_sign"
        case openTerminal = "open_terminal"
        case sealedReveal = "sealed_reveal"
        case recoveryPhrase = "recovery_phrase"
        case manualGuardUpdate = "manual_guard_update"
    }

    public let kind: ActionKind
    public let cardTitle: String
    public let requester: String
    public let reason: String
    public let exactCommand: String
    public let scope: String
    public let chainHeadWords: String

    public init(
        kind: ActionKind,
        cardTitle: String,
        requester: String,
        reason: String,
        exactCommand: String,
        scope: String,
        chainHeadWords: String
    ) {
        self.kind = kind
        self.cardTitle = cardTitle
        self.requester = requester
        self.reason = reason
        self.exactCommand = exactCommand
        self.scope = scope
        self.chainHeadWords = chainHeadWords
    }
}

/// Closed wire kind for `trust.request_secret_input` matching `SecretInputKind` in `steery-guard-ipc`.
public enum GuardSecretInputKind: String, Codable, Sendable {
    case cardSecret = "card_secret"
    case oauthClientSecret = "oauth_client_secret"
    case slackToken = "slack_token"
    case modelApiKey = "model_api_key"
}

public struct GuardSecretInputRequest: Codable, Sendable, Equatable {
    public let kind: String
    public let label: String
    public let placeholder: String
    public let allowedHosts: [String]

    public init(kind: String, label: String, placeholder: String = "Enter secret", allowedHosts: [String] = []) {
        self.kind = kind
        self.label = label
        self.placeholder = placeholder
        self.allowedHosts = allowedHosts
    }
}

public struct GuardSecretInputResult: Codable, Sendable, Equatable {
    public let secretHandle: UUID
    public let labelHint: String

    public init(secretHandle: UUID, labelHint: String = "Given") {
        self.secretHandle = secretHandle
        self.labelHint = labelHint
    }
}

public struct GuardPastePushPayload: Codable, Sendable, Equatable {
    public let textUTF8: String?
    public let attachmentIDs: [UUID]
    public let deeplinkURL: String?

    public init(textUTF8: String? = nil, attachmentIDs: [UUID] = [], deeplinkURL: String? = nil) {
        self.textUTF8 = textUTF8
        self.attachmentIDs = attachmentIDs
        self.deeplinkURL = deeplinkURL
    }
}

public struct GuardAudioState: Codable, Sendable, Equatable {
    public let recording: Bool
    public let muted: Bool
    public let level: Double
    public let sessionLabel: String?

    public init(recording: Bool, muted: Bool, level: Double, sessionLabel: String? = nil) {
        self.recording = recording
        self.muted = muted
        self.level = min(1.0, max(0.0, level))
        self.sessionLabel = sessionLabel
    }
}

public struct GuardUpdateApprovalModel: Codable, Sendable, Equatable {
    public let version: String
    public let sequence: UInt64
    public let installedSequence: UInt64
    public let gitCommit: String
    public let gitCommitURL: String
    public let attestationURL: String
    public let rekorLogURL: String
    public let rootSignatureOK: Bool
    public let antiRollbackOK: Bool
    public let sha256OK: Bool
    public let localProbeOK: Bool?
    public let requireTouchID: Bool

    public init(
        version: String,
        sequence: UInt64,
        installedSequence: UInt64,
        gitCommit: String,
        attestationURL: String,
        rekorLogURL: String,
        rootSignatureOK: Bool,
        antiRollbackOK: Bool,
        sha256OK: Bool,
        localProbeOK: Bool? = nil,
        requireTouchID: Bool = false
    ) {
        self.version = version
        self.sequence = sequence
        self.installedSequence = installedSequence
        self.gitCommit = gitCommit
        self.gitCommitURL = "https://github.com/steery-dev/guard/commit/\(gitCommit)"
        self.attestationURL = attestationURL
        self.rekorLogURL = rekorLogURL
        self.rootSignatureOK = rootSignatureOK
        self.antiRollbackOK = antiRollbackOK
        self.sha256OK = sha256OK
        self.localProbeOK = localProbeOK
        self.requireTouchID = requireTouchID
    }

    public var allRequiredChecksPassed: Bool {
        rootSignatureOK && antiRollbackOK && sha256OK && (localProbeOK ?? true)
    }
}

/// Closed schema for messages sent from sandboxed WebKit JS (`guardBridge`) to `SteeryWebHost`.
public enum GuardWebBridgeEvent: Codable, Sendable, Equatable {
    case measureHeight(surfaceID: String, heightPx: Double)
    case hoverHit(surfaceID: String, x: Double, y: Double, label: String, detail: String?)
    case selectExplain(surfaceID: String, itemID: String)
    case zipperDepth(surfaceID: String, depth: Int)
    case formValue(surfaceID: String, field: String, value: String)
    case sessionAsk(surfaceID: String, prompt: String)
    case openLink(surfaceID: String, url: String)
}

public struct GuardPictureTileMetadata: Codable, Sendable, Equatable {
    public let surfaceID: String
    public let tileIndex: Int
    public let widthPx: Int
    public let heightPx: Int
    public let scale: Double
    public let byteSize: Int
    public let sha256Hex: String
    public let mime: String

    public init(
        surfaceID: String,
        tileIndex: Int,
        widthPx: Int,
        heightPx: Int,
        scale: Double,
        byteSize: Int,
        sha256Hex: String,
        mime: String = "image/png"
    ) {
        self.surfaceID = surfaceID
        self.tileIndex = tileIndex
        self.widthPx = widthPx
        self.heightPx = heightPx
        self.scale = scale
        self.byteSize = byteSize
        self.sha256Hex = sha256Hex
        self.mime = mime
    }
}
