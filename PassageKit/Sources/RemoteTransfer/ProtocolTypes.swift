import Foundation

/// Encrypted CLI -> App metadata envelope (used in `pair` and optional hint in `ask`).
public struct CliMeta: Codable, Sendable, Equatable {
    public let hostname: String
    public let hasStore: Bool
    public let storeMode: String?
    public let gitRemote: String?
    public let candidatePq: String?
    public let candidateClassic: String?

    public init(
        hostname: String,
        hasStore: Bool,
        storeMode: String? = nil,
        gitRemote: String? = nil,
        candidatePq: String? = nil,
        candidateClassic: String? = nil
    ) {
        self.hostname = hostname
        self.hasStore = hasStore
        self.storeMode = storeMode
        self.gitRemote = gitRemote
        self.candidatePq = candidatePq
        self.candidateClassic = candidateClassic
    }

    enum CodingKeys: String, CodingKey {
        case hostname
        case hasStore = "has_store"
        case storeMode = "store_mode"
        case gitRemote = "git_remote"
        case candidatePq = "candidate_pq"
        case candidateClassic = "candidate_classic"
    }
}

/// Encrypted App -> CLI reply payload for `passage ask`.
/// Serializes as internally-tagged JSON matching Rust `#[serde(tag = "status", rename_all = "snake_case")]`.
public enum AskReply: Codable, Sendable, Equatable {
    case ok(secret: String, kind: String, entry: String)
    case cancelled

    private enum CodingKeys: String, CodingKey {
        case status
        case secret
        case kind
        case entry
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let status = try container.decode(String.self, forKey: .status)
        switch status {
        case "ok":
            let secret = try container.decode(String.self, forKey: .secret)
            let kind = try container.decode(String.self, forKey: .kind)
            let entry = try container.decode(String.self, forKey: .entry)
            self = .ok(secret: secret, kind: kind, entry: entry)
        case "cancelled":
            self = .cancelled
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .status,
                in: container,
                debugDescription: "Unknown AskReply status: \(status)"
            )
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .ok(let secret, let kind, let entry):
            try container.encode("ok", forKey: .status)
            try container.encode(secret, forKey: .secret)
            try container.encode(kind, forKey: .kind)
            try container.encode(entry, forKey: .entry)
        case .cancelled:
            try container.encode("cancelled", forKey: .status)
        }
    }
}

/// Action payload inside an approved `PairReply`.
public enum PairAction: Codable, Sendable, Equatable {
    /// Flow A: Desktop has store -> Phone sends its recipient(s) to be added on Desktop.
    case addPhoneRecipient(
        deviceName: String,
        recipient: String,
        recipientPq: String? = nil,
        recipientClassic: String? = nil
    )
    /// Flow B: Phone has store -> Phone added Desktop, re-encrypted, and pushed.
    case addedToPhoneStore(
        deviceName: String,
        storeMode: String,
        gitRemote: String,
        branch: String,
        reencrypted: Int
    )

    fileprivate enum CodingKeys: String, CodingKey {
        case action
        case deviceName = "device_name"
        case recipient
        case recipientPq = "recipient_pq"
        case recipientClassic = "recipient_classic"
        case storeMode = "store_mode"
        case gitRemote = "git_remote"
        case branch
        case reencrypted
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let action = try container.decode(String.self, forKey: .action)
        switch action {
        case "add_phone_recipient":
            self = .addPhoneRecipient(
                deviceName: try container.decode(String.self, forKey: .deviceName),
                recipient: try container.decode(String.self, forKey: .recipient),
                recipientPq: try container.decodeIfPresent(String.self, forKey: .recipientPq),
                recipientClassic: try container.decodeIfPresent(String.self, forKey: .recipientClassic)
            )
        case "added_to_phone_store":
            self = .addedToPhoneStore(
                deviceName: try container.decode(String.self, forKey: .deviceName),
                storeMode: try container.decode(String.self, forKey: .storeMode),
                gitRemote: try container.decode(String.self, forKey: .gitRemote),
                branch: try container.decode(String.self, forKey: .branch),
                reencrypted: try container.decode(Int.self, forKey: .reencrypted)
            )
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .action,
                in: container,
                debugDescription: "Unknown PairAction: \(action)"
            )
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try encodeFields(into: &container)
    }

    fileprivate func encodeFields(into container: inout KeyedEncodingContainer<CodingKeys>) throws {
        switch self {
        case .addPhoneRecipient(let deviceName, let recipient, let recipientPq, let recipientClassic):
            try container.encode("add_phone_recipient", forKey: .action)
            try container.encode(deviceName, forKey: .deviceName)
            try container.encode(recipient, forKey: .recipient)
            try container.encodeIfPresent(recipientPq, forKey: .recipientPq)
            try container.encodeIfPresent(recipientClassic, forKey: .recipientClassic)
        case .addedToPhoneStore(let deviceName, let storeMode, let gitRemote, let branch, let reencrypted):
            try container.encode("added_to_phone_store", forKey: .action)
            try container.encode(deviceName, forKey: .deviceName)
            try container.encode(storeMode, forKey: .storeMode)
            try container.encode(gitRemote, forKey: .gitRemote)
            try container.encode(branch, forKey: .branch)
            try container.encode(reencrypted, forKey: .reencrypted)
        }
    }
}

/// Encrypted App -> CLI reply payload for `passage pair`.
/// Flattens `status` and `PairAction`'s `action` + fields into a single JSON object,
/// matching Rust `PairReply::Ok(PairAction)` / `PairReply::Cancelled`.
public enum PairReply: Codable, Sendable, Equatable {
    case ok(PairAction)
    case cancelled

    private enum StatusCodingKeys: String, CodingKey {
        case status
    }

    public init(from decoder: any Decoder) throws {
        let statusContainer = try decoder.container(keyedBy: StatusCodingKeys.self)
        let status = try statusContainer.decode(String.self, forKey: .status)
        switch status {
        case "ok":
            let action = try PairAction(from: decoder)
            self = .ok(action)
        case "cancelled":
            self = .cancelled
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .status,
                in: statusContainer,
                debugDescription: "Unknown PairReply status: \(status)"
            )
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var statusContainer = encoder.container(keyedBy: StatusCodingKeys.self)
        switch self {
        case .ok(let action):
            try statusContainer.encode("ok", forKey: .status)
            var actionContainer = encoder.container(keyedBy: PairAction.CodingKeys.self)
            try action.encodeFields(into: &actionContainer)
        case .cancelled:
            try statusContainer.encode("cancelled", forKey: .status)
        }
    }
}

/// `GET /v1/sessions/{sid}` response body.
public struct SessionGetResponse: Codable, Sendable, Equatable {
    public let pkCli: String
    public let cliMeta: String?

    public init(pkCli: String, cliMeta: String? = nil) {
        self.pkCli = pkCli
        self.cliMeta = cliMeta
    }

    enum CodingKeys: String, CodingKey {
        case pkCli = "pk_cli"
        case cliMeta = "cli_meta"
    }
}

/// `POST /v1/sessions/{sid}/reply` request body.
public struct SessionReplyPost: Codable, Sendable, Equatable {
    public let reply: String

    public init(reply: String) {
        self.reply = reply
    }
}
