import Foundation
import Testing
@testable import ChabiAuth

final class MemoryStore: RefreshTokenStore, @unchecked Sendable {
    private let lock = NSLock()
    private var token: String?
    init(_ token: String? = nil) { self.token = token }
    func load() -> String? { lock.withLock { token } }
    func save(_ token: String) { lock.withLock { self.token = token } }
    func clear() { lock.withLock { token = nil } }
}

actor FakeAPI: AuthAPI {
    var refreshes: [String] = []
    var signedOut: [String] = []
    let refreshError: (any Error)?
    let signOutError: (any Error)?
    let rejected: Set<String>

    init(refreshError: (any Error)? = nil, signOutError: (any Error)? = nil, rejected: Set<String> = []) {
        self.refreshError = refreshError
        self.signOutError = signOutError
        self.rejected = rejected
    }

    func register(name _: String, email _: String, password _: String) {}
    func signIn(email _: String, password _: String) -> Tokens {
        Tokens(accessToken: "access-0", refreshToken: "refresh-0", expiresAt: .now + 900)
    }
    func refresh(_ token: String) async throws -> Tokens {
        refreshes.append(token)
        let n = refreshes.count
        try await Task.sleep(for: .milliseconds(50))
        if let refreshError { throw refreshError }
        return Tokens(accessToken: "access-\(n)", refreshToken: "refresh-\(n)", expiresAt: .now + 900)
    }
    func profile(accessToken: String) throws -> Profile {
        if rejected.contains(accessToken) { throw ChabiError(status: 401, code: "invalid_token") }
        return Profile(id: accessToken, email: "ada@example.com", name: nil, roles: [], permissions: [])
    }
    func signOut(refreshToken: String) throws {
        signedOut.append(refreshToken)
        if let signOutError { throw signOutError }
    }
}

@Suite struct ProtocolTests {
    @Test func challengeMatchesRFC7636() {
        #expect(PKCE(verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk").challenge
            == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    }

    @Test func everySignInGetsANewVerifier() throws {
        let (a, b) = (try PKCE(), try PKCE())
        #expect(a.verifier.count == 43 && a.verifier != b.verifier)
    }

    @Test func formValuesAreEscaped() {
        #expect(String(decoding: formEncode(["a": "x+y&z=1 ü"]), as: UTF8.self) == "a=x%2By%26z%3D1%20%C3%BC")
    }

    @Test func bothErrorShapesAreRead() {
        #expect(errorCode(in: Data(#"{"error":{"code":"account_locked"}}"#.utf8)) == "account_locked")
        #expect(errorCode(in: Data(#"{"error":"invalid_grant"}"#.utf8)) == "invalid_grant")
        #expect(errorCode(in: Data("<html>".utf8)) == "unexpected_response")
    }

    @Test(arguments: ["http://id.example.com", "http://localhost.example.com", "http://127.0.0.1@evil.test", "ftp://localhost", ""])
    func insecureServersAreRefused(url: String) {
        #expect(throws: AuthError.self) { try Configuration(url: url, issuer: "x", clientID: "x", redirectURI: "x") }
    }

    @Test(arguments: ["https://id.example.com", "http://localhost:8080", "http://127.0.0.1:8080"])
    func secureAndLocalServersAreAccepted(url: String) throws {
        _ = try Configuration(url: url, issuer: "x", clientID: "x", redirectURI: "x")
    }
}

@Suite struct SessionTests {
    @Test func concurrentCallersShareOneRefresh() async throws {
        let (api, store) = (FakeAPI(), MemoryStore("stored"))
        let session = AuthSession(api: api, store: store)
        let ids = try await withThrowingTaskGroup(of: String.self) { group in
            for _ in 0..<10 { group.addTask { try await session.profile().id } }
            return try await group.reduce(into: Set<String>()) { $0.insert($1) }
        }
        #expect(ids == ["access-1"])
        #expect(await api.refreshes == ["stored"])
        #expect(store.load() == "refresh-1")
    }

    @Test func rejectedAccessTokenIsRefreshedOnce() async throws {
        let api = FakeAPI(rejected: ["access-0"])
        let session = AuthSession(api: api, store: MemoryStore())
        try await session.signIn(email: "", password: "")
        #expect(try await session.profile().id == "access-1")
        #expect(await api.refreshes == ["refresh-0"])
    }

    @Test func invalidGrantEndsTheSession() async throws {
        let store = MemoryStore("stored")
        let session = AuthSession(api: FakeAPI(refreshError: ChabiError(status: 400, code: "invalid_grant")), store: store)
        await #expect(throws: AuthError.signedOut) { try await session.profile() }
        #expect(store.load() == nil)
    }

    @Test func networkFailureKeepsTheSession() async throws {
        let store = MemoryStore("stored")
        let session = AuthSession(api: FakeAPI(refreshError: URLError(.notConnectedToInternet)), store: store)
        await #expect(throws: URLError.self) { try await session.profile() }
        #expect(store.load() == "stored")
    }

    @Test func signOutClearsTheDeviceEvenOffline() async throws {
        let store = MemoryStore("stored")
        let session = AuthSession(api: FakeAPI(signOutError: URLError(.notConnectedToInternet)), store: store)
        await #expect(throws: URLError.self) { try await session.signOut() }
        #expect(store.load() == nil)
        await #expect(throws: AuthError.signedOut) { try await session.profile() }
    }

    @Test func signOutDuringARefreshRevokesTheNewToken() async throws {
        let (api, store) = (FakeAPI(), MemoryStore("stored"))
        let session = AuthSession(api: api, store: store)
        let profile = Task { try await session.profile() }
        while await api.refreshes.isEmpty { await Task.yield() }
        try await session.signOut()
        _ = try? await profile.value
        #expect(await api.signedOut == ["refresh-1"])
        #expect(store.load() == nil)
    }
}

/// Runs against a real Chabi prepared by examples/setup.sh:
///   set -a; . examples/.env; set +a; CHABI_LIVE_TEST=1 swift test
private let env = ProcessInfo.processInfo.environment

@Test(.enabled(if: env["CHABI_LIVE_TEST"] == "1"))
func liveSignInRefreshAndSignOut() async throws {
    let config = try Configuration(
        url: try #require(env["CHABI_URL"]), issuer: try #require(env["CHABI_ISSUER"]),
        clientID: try #require(env["CHABI_PKCE_CLIENT_ID"]), redirectURI: try #require(env["CHABI_PKCE_REDIRECT_URI"]))
    let api = ChabiAPI(config)
    let email = "ios-\(UUID().uuidString.lowercased())@example.com"
    let password = try randomString()
    try await api.register(name: "Ada", email: email, password: password)

    await #expect(throws: ChabiError(status: 401, code: "invalid_credentials")) {
        try await api.signIn(email: email, password: "wrong " + password)
    }
    let first = try await api.signIn(email: email, password: password)
    let profile = try await api.profile(accessToken: first.accessToken)
    #expect(profile.email == email && profile.name == "Ada")

    let second = try await api.refresh(first.refreshToken)
    #expect(second.refreshToken != first.refreshToken)
    try await api.signOut(refreshToken: second.refreshToken)
    await #expect(throws: ChabiError(status: 400, code: "invalid_grant")) { try await api.refresh(second.refreshToken) }
}
