import Foundation

public struct Configuration: Sendable {
    public let url: URL
    public let issuer: String
    public let clientID: String
    public let redirectURI: String

    /// There is deliberately no client secret: anything shipped in an app can
    /// be extracted from it. Plain HTTP is accepted only for this machine.
    public init(url: String, issuer: String, clientID: String, redirectURI: String) throws {
        guard let parsed = URL(string: url), let host = parsed.host(), parsed.user() == nil,
              parsed.scheme == "https" || (parsed.scheme == "http" && ["localhost", "127.0.0.1"].contains(host))
        else { throw AuthError.invalidConfiguration("CHABI_URL must use https (http is allowed for localhost)") }
        guard !clientID.isEmpty else { throw AuthError.invalidConfiguration("CHABI_CLIENT_ID is not set") }
        self.url = parsed
        self.issuer = issuer
        self.clientID = clientID
        self.redirectURI = redirectURI
    }
}

public struct Tokens: Sendable {
    public let accessToken: String
    public let refreshToken: String
    public let expiresAt: Date

    public init(accessToken: String, refreshToken: String, expiresAt: Date) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
    }
}

public struct Profile: Decodable, Sendable, Equatable {
    public let id: String
    public let email: String
    public let name: String?
    public let roles: [String]?
    public let permissions: [String]?
}

/// An error answered by Chabi. `code` is stable; show messages based on it.
public struct ChabiError: Error, Sendable, Equatable {
    public let status: Int
    public let code: String

    public init(status: Int, code: String) {
        self.status = status
        self.code = code
    }
}

public enum AuthError: Error, Sendable, Equatable {
    case signedOut
    case responseMismatch
    case invalidResponse
    case randomUnavailable
    case invalidConfiguration(String)
    case keychain(OSStatus)
}
