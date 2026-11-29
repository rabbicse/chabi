import Foundation

/// Owns the tokens. Chabi's refresh tokens work once, and using one twice
/// revokes the whole session, so there must be exactly one `AuthSession` in
/// the app and it never runs two refreshes at the same time.
public actor AuthSession {
    private let api: any AuthAPI
    private let store: any RefreshTokenStore
    private var tokens: Tokens?
    private var refreshTask: Task<Tokens, any Error>?

    public init(api: any AuthAPI, store: any RefreshTokenStore) {
        self.api = api
        self.store = store
    }

    public func register(name: String, email: String, password: String) async throws {
        try await api.register(name: name, email: email, password: password)
    }

    public func signIn(email: String, password: String) async throws {
        try keep(try await api.signIn(email: email, password: password))
    }

    /// Whether there is a session to resume after the app was restarted.
    public func hasSession() throws -> Bool { try tokens != nil || store.load() != nil }

    public func profile() async throws -> Profile {
        let token = try await accessToken()
        do {
            return try await api.profile(accessToken: token)
        } catch let error as ChabiError where error.status == 401 {
            // Refused before its expiry, for example after a key change. Try once more.
            return try await api.profile(accessToken: try await accessToken(replacing: token))
        }
    }

    /// Signs out on this device even when Chabi cannot be reached. In that
    /// case the error is thrown after the local tokens are gone.
    public func signOut() async throws {
        // Let a running refresh finish: its new token is the one to revoke.
        while let running = refreshTask { _ = try? await running.value }
        let refreshToken = try tokens?.refreshToken ?? store.load()
        tokens = nil
        try store.clear()
        if let refreshToken { try await api.signOut(refreshToken: refreshToken) }
    }

    /// A valid access token, refreshed if it expires within 30 seconds or is
    /// the one the server just rejected. Callers share a running refresh.
    func accessToken(replacing rejected: String? = nil) async throws -> String {
        if let tokens, tokens.accessToken != rejected, tokens.expiresAt.timeIntervalSinceNow > 30 {
            return tokens.accessToken
        }
        if let refreshTask { return try await refreshTask.value.accessToken }
        guard let current = try tokens?.refreshToken ?? store.load() else { throw AuthError.signedOut }
        let task = Task { try await self.runRefresh(current) }
        refreshTask = task
        return try await task.value.accessToken
    }

    private func runRefresh(_ current: String) async throws -> Tokens {
        defer { refreshTask = nil }
        do {
            let fresh = try await api.refresh(current)
            try keep(fresh)
            return fresh
        } catch let error as ChabiError where error.code == "invalid_grant" {
            // Expired, revoked or already used: the user has to sign in again.
            // Any other error (such as no network) keeps the session.
            tokens = nil
            try store.clear()
            throw AuthError.signedOut
        }
    }

    private func keep(_ fresh: Tokens) throws {
        // Memory first: if the Keychain fails, this run still has the new token.
        tokens = fresh
        do {
            try store.save(fresh.refreshToken)
        } catch {
            // Never leave a used token behind; replaying it would look like theft.
            try? store.clear()
            throw error
        }
    }
}
