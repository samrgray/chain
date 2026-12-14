import SwiftUI
import UserNotifications

@MainActor
final class AppModel: ObservableObject {
    static let shared = AppModel()

    enum Phase { case loading, onboarding, ready }

    struct Row: Identifiable, Hashable {
        var id: String
        var title: String
        var preview: String
        var updatedAt: Date
    }

    @Published var phase: Phase = .loading
    @Published var rows: [Row] = []
    @Published var directory = Directory(users: [])
    @Published var errorMessage: String?
    @Published var isAdmin = false
    /// Bumped after every sync so open conversations reload.
    @Published var revision = 0
    /// Conversation to open (from a tapped notification).
    @Published var route: String?
    /// App lock: `locked` blocks the app until Face ID or passcode;
    /// `obscured` hides content in the app switcher.
    @Published var locked = false
    @Published var obscured = false
    private var backgroundedAt: Date?
    private var unlocking = false
    /// Who’s typing: conversation → person → when the indicator expires.
    @Published var typing: [String: [String: Date]] = [:]
    /// The conversation on screen, so its notifications stay quiet.
    var openConversation: String?

    private(set) var engine: Engine?
    private var socket: LiveSocket?
    private var syncing = false
    private var syncAgain = false

    var userID: String? { Keychain.string(.userID) }
    var deviceID: String? { Keychain.string(.deviceID) }

    func start() {
        guard phase == .loading else { return }
        if AppLock.enabled { locked = true }
        if let engine = Engine.load() {
            self.engine = engine
            phase = .ready
            afterSignIn()
        } else {
            phase = .onboarding
        }
    }

    // MARK: Onboarding

    /// Creates the account and returns the recovery words. The app stays on
    /// the onboarding screens until `finishOnboarding()`.
    func signUp(name: String, invite: String) async throws -> [String] {
        let (engine, phrase) = try await Engine.signUp(displayName: name, inviteCode: invite)
        self.engine = engine
        return phrase.split(separator: " ").map(String.init)
    }

    func recover(phrase: String) async throws {
        engine = try await Engine.recover(phrase: phrase)
        finishOnboarding()
    }

    func finishOnboarding() {
        phase = .ready
        afterSignIn()
    }

    private func afterSignIn() {
        Task { await requestNotifications() }
        connect()
        Task { await refresh() }
    }

    // MARK: Sync

    func refresh() async {
        guard let engine else { return }
        if syncing { syncAgain = true; return }
        syncing = true
        defer { syncing = false }
        repeat {
            syncAgain = false
            do {
                try await engine.syncAll()
                errorMessage = nil
            } catch {
                errorMessage = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
            }
            await reload()
        } while syncAgain
    }

    func reload() async {
        guard let engine else { return }
        directory = Cache.directory()
        let me = userID
        var newRows: [Row] = []
        for s in await engine.summaries() {
            var last = s.lastMessage
            if let m = last, m.kind != "system", m.decodedBody?.isShown != true {
                // The newest entry is a reaction or edit: preview the newest real message.
                last = await engine.messages(s.id, limit: 50).first { $0.kind == "system" || $0.decodedBody?.isShown == true }
            }
            newRows.append(Row(id: s.id,
                               title: Cache.title(for: s.id, me: me),
                               preview: last.map { preview($0) } ?? "",
                               updatedAt: Date(timeIntervalSince1970: TimeInterval(s.updatedAt))))
        }
        rows = newRows
        revision += 1
    }

    func nudge() { Task { await refresh() } }

    private func handleLive(_ text: String) {
        guard let data = text.data(using: .utf8),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else { return nudge() }
        if obj["type"] as? String == "typing",
           let conv = obj["conversation_id"] as? String, let user = obj["user_id"] as? String {
            if obj["typing"] as? Bool == true {
                typing[conv, default: [:]][user] = Date().addingTimeInterval(8)
            } else {
                typing[conv]?[user] = nil
            }
            return
        }
        if obj["type"] as? String == "message", let conv = obj["conversation_id"] as? String {
            // A new message usually ends someone’s typing; they’ll re-signal if not.
            typing[conv] = nil
        }
        nudge()
    }

    func typers(in conversationID: String, at now: Date) -> [String] {
        (typing[conversationID] ?? [:]).filter { $0.value > now && $0.key != userID }.map(\.key).sorted()
    }

    func setTyping(_ isTyping: Bool, in conversationID: String) {
        guard ChatPrefs.sendTyping, let engine else { return }
        Task { await engine.sendTyping(isTyping, in: conversationID) }
    }

    /// Sends a read receipt for the newest incoming message, once.
    func markRead(_ localID: String, in conversationID: String) async {
        guard ChatPrefs.sendReadReceipts, let engine, ReadMarks.last(conversationID) != localID else { return }
        ReadMarks.set(localID, for: conversationID)
        try? await engine.markRead(localID, in: conversationID)
        await reload()
    }

    func preview(_ m: StoredMessage) -> String {
        if let text = m.decodedBody?.summary { return m.outgoing ? "You: \(text)" : text }
        return systemText(m) ?? ""
    }

    func systemText(_ m: StoredMessage) -> String? {
        guard let s = m.systemBody else { return nil }
        if s.type == "undecryptable" { return "A message couldn’t be decrypted." }
        let me = userID
        func names(_ certs: [SystemBody.SystemCert]?) -> [String] {
            Array(Set((certs ?? []).map { $0.userId })).map { $0 == me ? "You" : directory.name($0) }.sorted()
        }
        let added = names(s.added), removed = names(s.removed)
        var parts: [String] = []
        if !added.isEmpty { parts.append("\(added.joined(separator: ", ")) added a device") }
        if !removed.isEmpty { parts.append("\(removed.joined(separator: ", ")) removed a device") }
        return parts.isEmpty ? nil : parts.joined(separator: ". ")
    }

    // MARK: Actions

    func send(_ text: String, to conversationID: String) async {
        guard let engine else { return }
        do { try await engine.send(text: text, to: conversationID) } catch {
            errorMessage = "Not sent yet. Chain will retry when it can reach the server."
        }
        await reload()
    }

    func sendPhoto(_ data: Data, caption: String?, to conversationID: String) async {
        guard let engine else { return }
        guard let prepared = PhotoPrep.prepare(data) else {
            errorMessage = "That photo couldn’t be read."
            return
        }
        do {
            try await engine.send(image: prepared.jpeg, thumb: prepared.thumb, width: prepared.width,
                                  height: prepared.height, caption: caption, to: conversationID)
        } catch {
            errorMessage = "Photo not sent: \((error as? LocalizedError)?.errorDescription ?? error.localizedDescription)"
        }
        await reload()
    }

    /// Opens your Note to Self, creating it the first time.
    func noteToSelf() async throws -> String {
        if let id = Cache.noteToSelfID(me: userID), let engine, await engine.isJoined(id) { return id }
        return try await startConversation(with: [])
    }

    func react(_ emoji: String, to target: String, remove: Bool, in conversationID: String) async {
        guard let engine else { return }
        do { try await engine.react(emoji, to: target, remove: remove, in: conversationID) } catch {
            errorMessage = "Reaction not sent yet. Chain will retry."
        }
        await reload()
    }

    func setCatEars(_ on: Bool, in conversationID: String) async {
        guard let engine else { return }
        do { try await engine.setCatEars(on, in: conversationID) } catch {
            errorMessage = "Not sent yet. Chain will retry."
        }
        await reload()
    }

    func edit(_ target: String, text: String, in conversationID: String) async {
        guard let engine else { return }
        do { try await engine.edit(target, text: text, in: conversationID) } catch {
            errorMessage = "Edit not sent yet. Chain will retry."
        }
        await reload()
    }

    func delete(_ target: String, in conversationID: String) async {
        guard let engine else { return }
        do { try await engine.delete(target, in: conversationID) } catch {
            errorMessage = "Delete not sent yet. Chain will retry."
        }
        await reload()
    }

    func startConversation(with userIDs: [String]) async throws -> String {
        guard let engine else { throw EngineError.notSignedIn }
        let id = try await engine.createConversation(with: userIDs)
        await reload()
        return id
    }

    func messages(_ conversationID: String) async -> [StoredMessage] {
        guard let engine else { return [] }
        let newestFirst = await engine.messages(conversationID, limit: 1000)
        return Array(newestFirst.reversed())
    }

    func loadAdminStatus() async {
        guard let engine else { return }
        struct Me: Decodable { struct U: Decodable { var isAdmin: Int }; var user: U }
        if let me: Me = try? await engine.api.get("/v1/me") { isAdmin = me.user.isAdmin == 1 }
    }

    // MARK: Lifecycle and push

    func unlock() async {
        guard locked, !unlocking else { return }
        unlocking = true
        defer { unlocking = false }
        if await AppLock.authenticate("Unlock Chain") { locked = false }
    }

    func becameInactive() {
        if AppLock.enabled { obscured = true }
    }

    func becameActive() {
        obscured = false
        if AppLock.enabled, let away = backgroundedAt, Date().timeIntervalSince(away) >= AppLock.delay {
            locked = true
        }
        backgroundedAt = nil
        guard phase == .ready else { return }
        connect()
        nudge()
    }

    func enteredBackground() {
        // The Face ID prompt makes the app inactive but never backgrounds it,
        // so unlocking doesn’t re-lock.
        if backgroundedAt == nil { backgroundedAt = Date() }
        if AppLock.enabled { obscured = true }
        socket?.stop()
        guard let engine else { return }
        let id = UIApplication.shared.beginBackgroundTask(withName: "backup")
        Task {
            try? await engine.backUpHistory()
            UIApplication.shared.endBackgroundTask(id)
        }
    }

    private func connect() {
        guard let engine else { return }
        if socket == nil {
            socket = LiveSocket(api: engine.api) { [weak self] text in
                Task { @MainActor in self?.handleLive(text) }
            }
        }
        socket?.start()
    }

    private func requestNotifications() async {
        let granted = (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])) ?? false
        if granted { UIApplication.shared.registerForRemoteNotifications() }
    }

    func pushTokenReceived(_ token: String) {
        guard let engine else { return }
        Task { try? await engine.registerPushToken(token) }
    }
}

/// The live connection: the relay sends a small nudge when something arrives,
/// and the app syncs. Reconnects with backoff; pings keep it alive.
final class LiveSocket: @unchecked Sendable {
    private let api: API
    private let onMessage: (String) -> Void
    private var task: URLSessionWebSocketTask?
    private var running = false
    private var backoff: TimeInterval = 1
    private var pingTimer: Timer?

    init(api: API, onMessage: @escaping (String) -> Void) {
        self.api = api
        self.onMessage = onMessage
    }

    func start() {
        guard !running else { return }
        running = true
        open()
    }

    func stop() {
        running = false
        pingTimer?.invalidate()
        pingTimer = nil
        task?.cancel(with: .goingAway, reason: nil)
        task = nil
    }

    private func open() {
        guard running else { return }
        let t = api.webSocket()
        task = t
        t.resume()
        receive(t)
        DispatchQueue.main.async { [weak self] in
            self?.pingTimer?.invalidate()
            self?.pingTimer = Timer.scheduledTimer(withTimeInterval: 25, repeats: true) { [weak self] _ in
                self?.task?.send(.string("ping")) { _ in }
            }
        }
    }

    private func receive(_ t: URLSessionWebSocketTask) {
        t.receive { [weak self] result in
            guard let self, t === self.task else { return }
            switch result {
            case .success(let message):
                self.backoff = 1
                switch message {
                case .string(let s) where s == "pong": break
                case .string(let s): self.onMessage(s)
                default: self.onMessage("")
                }
                self.receive(t)
            case .failure:
                self.task = nil
                guard self.running else { return }
                let delay = self.backoff
                self.backoff = min(self.backoff * 2, 60)
                DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in self?.open() }
            }
        }
    }
}
