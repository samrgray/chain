import Foundation

struct APIError: LocalizedError {
    let status: Int
    let message: String
    let currentEpoch: UInt64?
    var errorDescription: String? { message }
}

/// Relay wire format for a device certificate: binary fields as base64.
struct CertJSON: Codable, Hashable {
    var userId: String
    var deviceId: String
    var deviceSignatureKey: String
    var accountPublicKey: String
    var issuedAt: UInt64
    var signature: String
    var platform: String?

    init(_ c: DeviceCertificate) {
        userId = c.userId
        deviceId = c.deviceId
        deviceSignatureKey = c.deviceSignatureKey.base64EncodedString()
        accountPublicKey = c.accountPublicKey.base64EncodedString()
        issuedAt = c.issuedAt
        signature = c.signature.base64EncodedString()
    }
}

struct DirectoryUser: Codable, Hashable, Identifiable {
    var id: String
    var displayName: String
    var accountPublicKey: String
    var devices: [CertJSON]
}

struct Directory: Codable {
    var users: [DirectoryUser]
    func user(_ id: String) -> DirectoryUser? { users.first { $0.id == id } }
    func name(_ id: String) -> String { user(id)?.displayName ?? "Someone" }
}

struct RemoteConversation: Codable, Hashable {
    var id: String
    var createdBy: String
    var createdAt: UInt64
    var memberUserIds: [String]
    var latestSeq: UInt64
}

struct RelayMessage: Codable {
    var seq: UInt64
    var kind: String
    var senderDeviceId: String
    var epoch: UInt64
    var data: String
    var createdAt: UInt64
    var own: Bool
}

struct Welcome: Codable {
    var id: Int
    var conversationId: String
    var seq: UInt64
    var data: String
}

final class API: @unchecked Sendable {
    let token: String?
    private let session: URLSession

    init(token: String?) {
        self.token = token
        let config = URLSessionConfiguration.default
        config.timeoutIntervalForRequest = 20
        config.waitsForConnectivity = false
        session = URLSession(configuration: config)
    }

    static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return d
    }()

    static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.keyEncodingStrategy = .convertToSnakeCase
        return e
    }()

    func get<T: Decodable>(_ path: String) async throws -> T {
        try await send("GET", path, body: nil as Empty?)
    }

    func post<T: Decodable, B: Encodable>(_ path: String, _ body: B) async throws -> T {
        try await send("POST", path, body: body)
    }

    func put<B: Encodable>(_ path: String, _ body: B) async throws {
        let _: Ok = try await send("PUT", path, body: body)
    }

    func delete(_ path: String) async throws {
        let _: Ok = try await send("DELETE", path, body: nil as Empty?)
    }

    func uploadBlob(_ data: Data) async throws -> String {
        var req = request("POST", "/v1/blobs")
        req.setValue("application/octet-stream", forHTTPHeaderField: "content-type")
        let (body, res) = try await session.upload(for: req, from: data)
        try check(res, body)
        struct R: Decodable { var id: String }
        return try API.decoder.decode(R.self, from: body).id
    }

    func downloadBlob(_ id: String) async throws -> Data {
        let (body, res) = try await session.data(for: request("GET", "/v1/blobs/\(id)"))
        try check(res, body)
        return body
    }

    func webSocket() -> URLSessionWebSocketTask {
        var url = URLComponents(url: Config.relayURL.appendingPathComponent("v1/connect"), resolvingAgainstBaseURL: false)!
        url.scheme = "wss"
        var req = URLRequest(url: url.url!)
        if let token { req.setValue("Bearer \(token)", forHTTPHeaderField: "authorization") }
        return session.webSocketTask(with: req)
    }

    struct Empty: Codable {}
    struct Ok: Decodable {}

    private func request(_ method: String, _ path: String) -> URLRequest {
        var req = URLRequest(url: URL(string: path, relativeTo: Config.relayURL)!)
        req.httpMethod = method
        if let token { req.setValue("Bearer \(token)", forHTTPHeaderField: "authorization") }
        return req
    }

    private func send<T: Decodable, B: Encodable>(_ method: String, _ path: String, body: B?) async throws -> T {
        var req = request(method, path)
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "content-type")
            req.httpBody = try API.encoder.encode(body)
        }
        let (data, res) = try await session.data(for: req)
        try check(res, data)
        if T.self == Ok.self { return Ok() as! T }
        return try API.decoder.decode(T.self, from: data)
    }

    private func check(_ res: URLResponse, _ data: Data) throws {
        guard let http = res as? HTTPURLResponse else { throw APIError(status: 0, message: "No response", currentEpoch: nil) }
        guard (200..<300).contains(http.statusCode) else {
            let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
            throw APIError(
                status: http.statusCode,
                message: obj?["error"] as? String ?? "Request failed (\(http.statusCode))",
                currentEpoch: (obj?["current_epoch"] as? NSNumber)?.uint64Value
            )
        }
    }
}
