import CryptoKit
import Foundation

/// The app’s message body format (JSON inside each encrypted MLS message).
struct MessageBody: Codable {
    var id: String
    /// "text" | "image" — shown in the timeline
    /// "reaction" | "edit" | "delete" | "read" — refer to the message in `target`
    /// "deleted" — what a deleted message is rewritten to
    var type: String
    var text: String?           // message, a photo’s caption, or an edit’s new text
    var image: ImageRef?
    var target: String?         // the message a reaction, edit or delete applies to
    var emoji: String?
    var remove: Bool?           // a reaction being taken back
    var edited: Bool?
    var catEars: Bool?          // a chat setting (type "settings"), shared by everyone in the chat

    static func text(_ s: String) -> MessageBody {
        MessageBody(id: UUID().uuidString, type: "text", text: s)
    }

    /// Text and photos (and deleted placeholders) appear in the timeline;
    /// reactions, edits and deletes only change other messages.
    var isShown: Bool { type == "text" || type == "image" || type == "deleted" || type == "settings" }

    /// What a notification or conversation preview shows.
    var summary: String? {
        switch type {
        case "image": if let t = text, !t.isEmpty { return "Photo: \(t)" } else { return "Photo" }
        case "text": return text
        case "deleted": return "Message deleted"
        case "settings": return catEars == true ? "Turned on cat ears" : "Turned off cat ears"
        default: return nil
        }
    }
}

/// A photo stored encrypted on the relay. The key never leaves the encrypted
/// message, so the relay holds a file it can’t open.
struct ImageRef: Codable, Hashable {
    var blob: String            // relay blob ID
    var key: String             // base64 AES-256-GCM key
    var width: Int
    var height: Int
    var thumb: String?          // tiny base64 JPEG shown while the photo loads
}

/// Membership notices written by the core (kind == "system").
struct SystemBody: Decodable {
    var type: String            // "membership" | "undecryptable"
    var added: [SystemCert]?
    var removed: [SystemCert]?
    var reason: String?
    struct SystemCert: Decodable { var userId: String; var deviceId: String }
}

extension StoredMessage {
    var decodedBody: MessageBody? { try? JSONDecoder().decode(MessageBody.self, from: body) }
    var systemBody: SystemBody? { kind == "system" ? try? API.decoder.decode(SystemBody.self, from: body) : nil }
}

enum EngineError: LocalizedError {
    case notSignedIn
    case invalidRecoveryPhrase
    var errorDescription: String? {
        switch self {
        case .notSignedIn: return "Not signed in."
        case .invalidRecoveryPhrase: return "Those words aren’t a valid recovery key. Check for typos."
        }
    }
}

/// Everything that talks to the relay and the encrypted store. Shared by the
/// app and the notification extension. Being an actor keeps operations in one
/// process in order; the store itself coordinates across processes.
actor Engine {
    let store: ChainStore
    let api: API
    let userID: String
    let deviceID: String

    private init(store: ChainStore, api: API, userID: String, deviceID: String) {
        self.store = store
        self.api = api
        self.userID = userID
        self.deviceID = deviceID
    }

    /// The signed-in engine, or nil before sign-up.
    static func load() -> Engine? {
        guard let token = Keychain.string(.deviceToken),
              let userID = Keychain.string(.userID),
              let deviceID = Keychain.string(.deviceID),
              let key = Keychain.data(.storageKey),
              let store = try? ChainStore.open(path: Config.databasePath, storageKey: key),
              (try? store.hasDevice()) == true
        else { return nil }
        return Engine(store: store, api: API(token: token), userID: userID, deviceID: deviceID)
    }

    // MARK: Sign-up and recovery

    /// Creates an account. Returns the 24-word recovery key to show once.
    static func signUp(displayName: String, inviteCode: String) async throws -> (Engine, String) {
        let phrase = generateRecoveryPhrase()
        let userID = try recoveryUserId(phrase: phrase)
        let keys = try RecoveryKeys.fromPhrase(phrase: phrase, userId: userID)
        let account = AccountKey.generate()
        let (store, cert, deviceID) = try freshStore(account: account, userID: userID)

        let unauthed = API(token: nil)
        struct Challenge: Decodable { var nonce: String }
        let challenge: Challenge = try await unauthed.post("/v1/challenge", API.Empty())
        let sig = account.signDeviceRegistration(userId: userID, deviceId: deviceID, nonce: Data(base64Encoded: challenge.nonce)!)
        struct SignUp: Encodable {
            var inviteCode, displayName, nonce, registrationSignature, recoveryTokenHash, sealedAccount, platform: String
            var cert: CertJSON
        }
        struct Token: Decodable { var deviceToken: String }
        let res: Token
        do {
            res = try await unauthed.post("/v1/signup", SignUp(
                inviteCode: inviteCode.trimmingCharacters(in: .whitespaces).uppercased(),
                displayName: displayName,
                nonce: challenge.nonce,
                registrationSignature: sig.base64EncodedString(),
                recoveryTokenHash: keys.recoveryTokenHash().base64EncodedString(),
                sealedAccount: try keys.sealAccountKey(account: account).base64EncodedString(),
                platform: "ios",
                cert: CertJSON(cert)
            ))
        } catch {
            discardLocalState()
            throw error
        }
        saveCredentials(token: res.deviceToken, userID: userID, deviceID: deviceID, account: account, keys: keys, name: displayName)
        let engine = Engine(store: store, api: API(token: res.deviceToken), userID: userID, deviceID: deviceID)
        try? await engine.ensureKeyPackages()
        return (engine, phrase)
    }

    /// Restores an account on this phone from the 24 words.
    static func recover(phrase: String) async throws -> Engine {
        guard isValidRecoveryPhrase(phrase: phrase) else { throw EngineError.invalidRecoveryPhrase }
        let userID = try recoveryUserId(phrase: phrase)
        let keys = try RecoveryKeys.fromPhrase(phrase: phrase, userId: userID)
        let unauthed = API(token: nil)

        struct Fetch: Encodable { var userId: String; var recoveryToken: String }
        struct Backup: Decodable { var label: String; var data: String }
        struct Fetched: Decodable { var sealedAccount: String; var backups: [Backup] }
        let fetched: Fetched = try await unauthed.post("/v1/recovery/fetch",
            Fetch(userId: userID, recoveryToken: keys.recoveryToken().base64EncodedString()))
        let account = try keys.openAccountKey(sealed: Data(base64Encoded: fetched.sealedAccount)!)

        discardLocalState()
        let (store, cert, deviceID) = try freshStore(account: account, userID: userID)
        struct Challenge: Decodable { var nonce: String }
        let challenge: Challenge = try await unauthed.post("/v1/challenge", API.Empty())
        let sig = account.signDeviceRegistration(userId: userID, deviceId: deviceID, nonce: Data(base64Encoded: challenge.nonce)!)
        struct Register: Encodable { var cert: CertJSON; var nonce, registrationSignature, platform: String }
        struct Token: Decodable { var deviceToken: String }
        let res: Token = try await unauthed.post("/v1/devices/register",
            Register(cert: CertJSON(cert), nonce: challenge.nonce, registrationSignature: sig.base64EncodedString(), platform: "ios"))

        // Message history from the encrypted backup.
        for backup in fetched.backups where backup.label.hasPrefix("history/") {
            if let sealed = Data(base64Encoded: backup.data),
               let history = try? keys.open(label: backup.label, sealed: sealed) {
                _ = try? store.importHistory(history: history, viewerUserId: userID)
            }
        }

        let api = API(token: res.deviceToken)
        struct Me: Decodable { struct U: Decodable { var displayName: String }; var user: U }
        let me: Me? = try? await api.get("/v1/me")
        saveCredentials(token: res.deviceToken, userID: userID, deviceID: deviceID, account: account, keys: keys, name: me?.user.displayName ?? "")
        let engine = Engine(store: store, api: api, userID: userID, deviceID: deviceID)
        try? await engine.ensureKeyPackages()
        return engine
    }

    private static func freshStore(account: AccountKey, userID: String) throws -> (ChainStore, DeviceCertificate, String) {
        let storageKey = randomBytes(32)
        Keychain.set(storageKey, for: .storageKey)
        let store = try ChainStore.open(path: Config.databasePath, storageKey: storageKey)
        let deviceID = randomID()
        let cert = try store.initDevice(account: account, userId: userID, deviceId: deviceID, now: nowSeconds())
        return (store, cert, deviceID)
    }

    private static func saveCredentials(token: String, userID: String, deviceID: String, account: AccountKey, keys: RecoveryKeys, name: String) {
        Keychain.set(token, for: .deviceToken)
        Keychain.set(userID, for: .userID)
        Keychain.set(deviceID, for: .deviceID)
        Keychain.set(account.secretBytes(), for: .accountKey)
        Keychain.set(keys.backupKeyBytes(), for: .backupKey)
        Keychain.set(name, for: .displayName)
    }

    /// Removes the local database and secrets (sign-up failed, or recovering
    /// over an old install).
    static func discardLocalState() {
        for suffix in ["", "-wal", "-shm"] {
            try? FileManager.default.removeItem(atPath: Config.databasePath + suffix)
        }
        for file in [Config.directoryFile, Config.pinsFile, Config.outboxFile] {
            try? FileManager.default.removeItem(at: file)
        }
        Keychain.removeAll()
    }

    // MARK: Sync

    /// Full refresh: welcomes, conversations, membership, key packages.
    func syncAll() async throws {
        try await processWelcomes()
        let directory = try await refreshDirectory()
        let remote: [RemoteConversation] = try await fetchConversations()
        for conv in remote where isJoined(conv.id) {
            if conv.latestSeq > ((try? store.lastSeq(conversationId: conv.id)) ?? 0) {
                _ = try? await syncConversation(conv.id)
            }
        }
        for conv in remote where isJoined(conv.id) {
            try? await reconcile(conv, directory: directory)
        }
        try? await flushOutbox()
        try? await ensureKeyPackages()
    }

    func isJoined(_ conversationID: String) -> Bool {
        (try? store.epoch(conversationId: conversationID)) != nil
    }

    /// Fetches and processes everything after our cursor, in order.
    @discardableResult
    func syncConversation(_ id: String) async throws -> [IngestOutcome] {
        guard isJoined(id) else { return [] }
        struct Page: Decodable { var messages: [RelayMessage] }
        var outcomes: [IngestOutcome] = []
        while true {
            let after = try store.lastSeq(conversationId: id)
            let page: Page = try await api.get("/v1/conversations/\(id)/messages?after=\(after)&limit=200")
            for m in page.messages {
                guard let data = Data(base64Encoded: m.data) else { continue }
                let outcome = try store.ingest(conversationId: id, seq: m.seq, own: m.own, sentAt: m.createdAt, data: data, ephemeral: false)
                if case let .stored(message) = outcome { applyAction(message) }
                outcomes.append(outcome)
            }
            if page.messages.count < 200 { break }
        }
        return outcomes
    }

    /// Applies an edit or delete to the message it targets, if it came from
    /// that message’s sender. Deleting rewrites the stored body, so the
    /// original no longer exists on this device.
    func applyAction(_ m: StoredMessage) {
        guard let action = m.decodedBody, let target = action.target,
              action.type == "edit" || action.type == "delete",
              let original = try? store.message(conversationId: m.conversationId, localId: target),
              original.senderUserId == m.senderUserId,
              var body = original.decodedBody, body.type != "deleted"
        else { return }
        if action.type == "edit" {
            guard body.type == "text" || body.type == "image" else { return }
            body.text = action.text
            body.edited = true
        } else {
            if let image = body.image { Attachments.remove(image.blob) }
            body = MessageBody(id: target, type: "deleted")
        }
        if let data = try? JSONEncoder().encode(body) {
            _ = try? store.replaceBody(conversationId: m.conversationId, localId: target, body: data)
        }
    }

    /// Decrypts a message carried in a push, but only if it’s the next one:
    /// skipping ahead would lose the messages in between.
    func ingestIfNext(_ id: String, seq: UInt64, data: Data) -> IngestOutcome? {
        guard isJoined(id), let last = try? store.lastSeq(conversationId: id), last + 1 == seq else { return nil }
        return try? store.ingest(conversationId: id, seq: seq, own: false, sentAt: nowSeconds(), data: data, ephemeral: false)
    }

    func processWelcomes() async throws {
        struct R: Decodable { var welcomes: [Welcome] }
        let r: R = try await api.get("/v1/welcomes")
        guard !r.welcomes.isEmpty else { return }
        var done: [Int] = []
        for w in r.welcomes {
            if let data = Data(base64Encoded: w.data) {
                // Fails harmlessly if we’re already in this conversation.
                _ = try? store.joinFromWelcome(welcome: data, afterSeq: w.seq, now: nowSeconds())
            }
            done.append(w.id)
        }
        struct Ack: Encodable { var ids: [Int] }
        let _: API.Ok = try await api.post("/v1/welcomes/ack", Ack(ids: done))
        for w in r.welcomes { _ = try? await syncConversation(w.conversationId) }
    }

    func fetchConversations() async throws -> [RemoteConversation] {
        struct R: Decodable { var conversations: [RemoteConversation] }
        let r: R = try await api.get("/v1/conversations")
        Cache.saveConversations(r.conversations)
        return r.conversations
    }

    @discardableResult
    func refreshDirectory() async throws -> Directory {
        let d: Directory = try await api.get("/v1/directory")
        Cache.saveDirectory(d)
        Pins.observe(d)
        return d
    }

    func ensureKeyPackages() async throws {
        struct Count: Decodable { var count: Int }
        let c: Count = try await api.get("/v1/keypackages/count")
        guard c.count < 10 else { return }
        let packages = try store.generateKeyPackages(count: 20).map { $0.base64EncodedString() }
        struct Upload: Encodable { var packages: [String] }
        let _: API.Ok = try await api.post("/v1/keypackages", Upload(packages: packages))
    }

    // MARK: Membership

    /// Brings a conversation’s MLS devices in line with its members’ current,
    /// trusted devices. One device leads (the lowest device ID among members);
    /// others step in if a change has waited more than two minutes.
    func reconcile(_ conv: RemoteConversation, directory: Directory, force: Bool = false) async throws {
        let current = Set(try store.members(conversationId: conv.id).map(\.deviceId))
        var wanted: [String: CertJSON] = [:]
        for uid in conv.memberUserIds {
            guard let user = directory.user(uid), Pins.isTrusted(user) else { continue }
            for d in user.devices where d.accountPublicKey == user.accountPublicKey { wanted[d.deviceId] = d }
        }
        let toAdd = Set(wanted.keys).subtracting(current)
        let toRemove = current.subtracting(wanted.keys).subtracting([deviceID])
        guard !toAdd.isEmpty || !toRemove.isEmpty else { Pending.clear(conv.id); return }

        let leader = current.min() == deviceID
        guard force || leader || Pending.waitedLong(conv.id) else { return }

        if !toRemove.isEmpty {
            let bundle = try store.removeDevices(conversationId: conv.id, deviceIds: Array(toRemove))
            try await publishCommit(conv.id, bundle, welcomeDevices: [])
        }
        if !toAdd.isEmpty {
            struct Claim: Encodable { var deviceIds: [String] }
            struct Claimed: Decodable { var packages: [String: String] }
            let claimed: Claimed = try await api.post("/v1/keypackages/claim", Claim(deviceIds: Array(toAdd)))
            var packages: [Data] = []
            var devices: [String] = []
            for (deviceId, b64) in claimed.packages {
                guard let data = Data(base64Encoded: b64),
                      let cert = try? inspectKeyPackage(keyPackage: data),
                      cert.deviceId == deviceId,
                      cert.accountPublicKey.base64EncodedString() == wanted[deviceId]?.accountPublicKey
                else { continue }
                packages.append(data)
                devices.append(deviceId)
            }
            guard !packages.isEmpty else { return }
            let bundle = try store.addDevices(conversationId: conv.id, keyPackages: packages)
            try await publishCommit(conv.id, bundle, welcomeDevices: devices)
        }
        Pending.clear(conv.id)
    }

    private func publishCommit(_ id: String, _ bundle: CommitBundle, welcomeDevices: [String]) async throws {
        struct W: Encodable { var deviceIds: [String]; var data: String }
        struct Post: Encodable { var kind: String; var epoch: UInt64; var data: String; var welcome: W? }
        struct Posted: Decodable { var seq: UInt64 }
        do {
            let posted: Posted = try await api.post("/v1/conversations/\(id)/messages", Post(
                kind: "commit",
                epoch: bundle.epoch,
                data: bundle.commit.base64EncodedString(),
                welcome: bundle.welcome.map { W(deviceIds: welcomeDevices, data: $0.base64EncodedString()) }
            ))
            _ = try store.confirmCommit(conversationId: id, seq: posted.seq)
        } catch let e as APIError where e.status == 409 {
            // Someone else changed the group first: drop ours, catch up, retry later.
            try? store.discardCommit(conversationId: id)
            _ = try? await syncConversation(id)
            throw e
        } catch {
            try? store.discardCommit(conversationId: id)
            throw error
        }
    }

    // MARK: Conversations and messages

    func createConversation(with userIDs: [String]) async throws -> String {
        let id = randomID()
        struct Create: Encodable { var conversationId: String; var memberUserIds: [String] }
        let _: API.Ok = try await api.post("/v1/conversations", Create(conversationId: id, memberUserIds: userIDs))
        try store.createConversation(conversationId: id, now: nowSeconds())
        let directory = try await refreshDirectory()
        let conv = RemoteConversation(id: id, createdBy: userID, createdAt: nowSeconds(),
                                      memberUserIds: Array(Set(userIDs + [userID])), latestSeq: 0)
        try await reconcile(conv, directory: directory, force: true)
        _ = try? await fetchConversations()
        return id
    }

    func send(text: String, to conversationID: String) async throws {
        try await send(MessageBody.text(text), to: conversationID, push: true)
    }

    func react(_ emoji: String, to target: String, remove: Bool, in conversationID: String) async throws {
        let body = MessageBody(id: UUID().uuidString, type: "reaction", target: target, emoji: emoji, remove: remove)
        try await send(body, to: conversationID, push: false)
    }

    /// “I’ve read up to this message.” Stored, so people who were offline
    /// still see it; silent, so it never notifies.
    func markRead(_ target: String, in conversationID: String) async throws {
        let body = MessageBody(id: UUID().uuidString, type: "read", target: target)
        try await send(body, to: conversationID, push: false)
    }

    /// Typing indicators go only to members with Chain open, and aren’t stored.
    func sendTyping(_ typing: Bool, in conversationID: String) async {
        struct T: Encodable { var typing: Bool }
        let _: API.Ok? = try? await api.post("/v1/conversations/\(conversationID)/typing", T(typing: typing))
    }

    /// Changes a setting for everyone in the chat. The newest one wins.
    func setCatEars(_ on: Bool, in conversationID: String) async throws {
        let body = MessageBody(id: UUID().uuidString, type: "settings", catEars: on)
        try await send(body, to: conversationID, push: false)
    }

    func edit(_ target: String, text: String, in conversationID: String) async throws {
        let body = MessageBody(id: UUID().uuidString, type: "edit", text: text, target: target)
        try await send(body, to: conversationID, push: false)
    }

    func delete(_ target: String, in conversationID: String) async throws {
        let body = MessageBody(id: UUID().uuidString, type: "delete", target: target)
        try await send(body, to: conversationID, push: false)
    }

    /// Encrypts, stores our own copy (applying it if it’s an edit or delete),
    /// and queues it for the relay. Reactions, edits and deletes are silent.
    private func send(_ body: MessageBody, to conversationID: String, push: Bool) async throws {
        let data = try JSONEncoder().encode(body)
        let ciphertext = try store.encryptOutgoing(conversationId: conversationID, body: data, now: nowSeconds())
        if let mine = try? store.message(conversationId: conversationID, localId: body.id) { applyAction(mine) }
        Outbox.add(.init(conversationID: conversationID, localID: body.id, data: ciphertext.base64EncodedString(), push: push))
        try await flushOutbox()
    }

    /// Encrypts a prepared JPEG with a fresh key, uploads the ciphertext, then
    /// sends a message that carries the key.
    func send(image jpeg: Data, thumb: Data?, width: Int, height: Int, caption: String?, to conversationID: String) async throws {
        let key = SymmetricKey(size: .bits256)
        let sealed = try AES.GCM.seal(jpeg, using: key).combined!
        let blobID = try await api.uploadBlob(sealed)
        let keyData = key.withUnsafeBytes { Data($0) }
        Attachments.store(jpeg, for: blobID)
        let body = MessageBody(
            id: UUID().uuidString, type: "image", text: caption,
            image: ImageRef(blob: blobID, key: keyData.base64EncodedString(), width: width, height: height,
                            thumb: thumb?.base64EncodedString())
        )
        try await send(body, to: conversationID, push: true)
    }

    /// The decrypted photo, from the local cache or downloaded and decrypted.
    func imageData(_ ref: ImageRef) async throws -> Data {
        if let cached = Attachments.cached(ref.blob) { return cached }
        let sealed = try await api.downloadBlob(ref.blob)
        guard let keyData = Data(base64Encoded: ref.key) else { throw EngineError.notSignedIn }
        let jpeg = try AES.GCM.open(AES.GCM.SealedBox(combined: sealed), using: SymmetricKey(data: keyData))
        Attachments.store(jpeg, for: ref.blob)
        return jpeg
    }

    func flushOutbox() async throws {
        struct Post: Encodable { var kind: String; var epoch: UInt64; var data: String; var push: Bool }
        struct Posted: Decodable { var seq: UInt64 }
        for item in Outbox.items() {
            let epoch = (try? store.epoch(conversationId: item.conversationID)) ?? 0
            let posted: Posted = try await api.post("/v1/conversations/\(item.conversationID)/messages",
                                                    Post(kind: "app", epoch: epoch, data: item.data, push: item.push ?? true))
            try store.markSent(conversationId: item.conversationID, localId: item.localID, seq: posted.seq)
            Outbox.remove(item.localID)
        }
    }

    func messages(_ conversationID: String, before: String? = nil, limit: UInt32 = 200) -> [StoredMessage] {
        (try? store.messages(conversationId: conversationID, before: before, limit: limit)) ?? []
    }

    func summaries() -> [ConversationSummary] {
        (try? store.conversations()) ?? []
    }

    // MARK: Account

    func registerPushToken(_ token: String) async throws {
        struct T: Encodable { var token: String }
        try await api.put("/v1/push-token", T(token: token))
    }

    func createInvite() async throws -> String {
        struct R: Decodable { var code: String }
        let r: R = try await api.post("/v1/invites", API.Empty())
        return r.code
    }

    func removeDevice(_ id: String) async throws {
        try await api.delete("/v1/devices/\(id)")
    }

    func certificate() -> DeviceCertificate? { try? store.certificate() }

    /// Uploads the encrypted message history so a recovered phone gets it back.
    func backUpHistory() async throws {
        guard let key = Keychain.data(.backupKey) else { return }
        let keys = try RecoveryKeys.fromCachedBackupKey(backupKey: key)
        let sealed = try keys.seal(label: "history/all", plaintext: try store.exportHistory())
        struct B: Encodable { var data: String }
        try await api.put("/v1/backups/history/all", B(data: sealed.base64EncodedString()))
    }
}

// MARK: - Small shared files in the App Group container

enum Cache {
    static func saveDirectory(_ d: Directory) {
        try? API.encoder.encode(d).write(to: Config.directoryFile, options: .atomic)
    }
    static func directory() -> Directory {
        (try? Data(contentsOf: Config.directoryFile)).flatMap { try? API.decoder.decode(Directory.self, from: $0) } ?? Directory(users: [])
    }
    private static var conversationsFile: URL { Config.container.appendingPathComponent("conversations.json") }
    static func saveConversations(_ c: [RemoteConversation]) {
        try? API.encoder.encode(c).write(to: conversationsFile, options: .atomic)
    }
    static func conversations() -> [RemoteConversation] {
        (try? Data(contentsOf: conversationsFile)).flatMap { try? API.decoder.decode([RemoteConversation].self, from: $0) } ?? []
    }

    /// Your conversation with only yourself, if you’ve started one.
    static func noteToSelfID(me: String?) -> String? {
        conversations().first { $0.memberUserIds == [me ?? ""] }?.id
    }

    /// “Ana” for one-on-one, “Ana, Jo” for groups; never includes yourself.
    static func title(for conversationID: String, me: String?) -> String {
        let directory = directory()
        guard let conv = conversations().first(where: { $0.id == conversationID }) else { return "Conversation" }
        let others = conv.memberUserIds.filter { $0 != me }.map { directory.name($0) }.sorted()
        return others.isEmpty ? "Note to Self" : others.joined(separator: ", ")
    }
}

/// Trust on first use: the first account key seen for each person is pinned.
/// A different key later means they reset their account; their devices aren’t
/// added until you accept the new key.
enum Pins {
    static func all() -> [String: String] {
        (try? Data(contentsOf: Config.pinsFile)).flatMap { try? JSONDecoder().decode([String: String].self, from: $0) } ?? [:]
    }
    private static func save(_ p: [String: String]) {
        try? JSONEncoder().encode(p).write(to: Config.pinsFile, options: .atomic)
    }
    static func observe(_ d: Directory) {
        var p = all()
        var changed = false
        for u in d.users where p[u.id] == nil { p[u.id] = u.accountPublicKey; changed = true }
        if changed { save(p) }
    }
    static func isTrusted(_ u: DirectoryUser) -> Bool { all()[u.id] == u.accountPublicKey }
    static func accept(_ u: DirectoryUser) {
        var p = all()
        p[u.id] = u.accountPublicKey
        save(p)
    }
}

/// When a membership change was first noticed, per conversation.
enum Pending {
    private static let key = "pendingMembership"
    private static var defaults: UserDefaults { UserDefaults(suiteName: Config.appGroup)! }
    static func waitedLong(_ id: String) -> Bool {
        var map = defaults.dictionary(forKey: key) as? [String: Double] ?? [:]
        let now = Date().timeIntervalSince1970
        if let first = map[id] { return now - first > 120 }
        map[id] = now
        defaults.set(map, forKey: key)
        return false
    }
    static func clear(_ id: String) {
        var map = defaults.dictionary(forKey: key) as? [String: Double] ?? [:]
        if map.removeValue(forKey: id) != nil { defaults.set(map, forKey: key) }
    }
}

/// Decrypted photos, cached in the App Group so the extension’s downloads
/// help the app. Files use iOS data protection; the cache can be cleared
/// anytime because the encrypted originals stay on the relay.
enum Attachments {
    private static var dir: URL {
        let d = Config.container.appendingPathComponent("Library/Caches/attachments", isDirectory: true)
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }
    static func url(_ blob: String) -> URL { dir.appendingPathComponent(blob).appendingPathExtension("jpg") }
    static func cached(_ blob: String) -> Data? { try? Data(contentsOf: url(blob)) }
    static func remove(_ blob: String) { try? FileManager.default.removeItem(at: url(blob)) }
    static func store(_ data: Data, for blob: String) {
        try? data.write(to: url(blob), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
}

/// Encrypted messages waiting to reach the relay (sent while offline).
enum Outbox {
    struct Item: Codable {
        var conversationID: String
        var localID: String
        var data: String
        var push: Bool? = true
    }
    static func items() -> [Item] {
        (try? Data(contentsOf: Config.outboxFile)).flatMap { try? JSONDecoder().decode([Item].self, from: $0) } ?? []
    }
    static func add(_ item: Item) { save(items() + [item]) }
    static func remove(_ localID: String) { save(items().filter { $0.localID != localID }) }
    static func contains(_ localID: String) -> Bool { items().contains { $0.localID == localID } }
    private static func save(_ items: [Item]) {
        try? JSONEncoder().encode(items).write(to: Config.outboxFile, options: .atomic)
    }
}
