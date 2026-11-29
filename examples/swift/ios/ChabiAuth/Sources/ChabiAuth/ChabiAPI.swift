import Foundation

/// The calls `AuthSession` needs; a protocol so tests can replace the network.
public protocol AuthAPI: Sendable {
    func register(name: String, email: String, password: String) async throws
    func signIn(email: String, password: String) async throws -> Tokens
    func refresh(_ refreshToken: String) async throws -> Tokens
    func profile(accessToken: String) async throws -> Profile
    func signOut(refreshToken: String) async throws
}

public final class ChabiAPI: AuthAPI {
    private let config: Configuration
    private let http: URLSession

    public init(_ config: Configuration) {
        self.config = config
        // Ephemeral: no tokens or profiles in an on-disk cache, and no cookies.
        let settings = URLSessionConfiguration.ephemeral
        settings.urlCache = nil
        settings.httpShouldSetCookies = false
        settings.timeoutIntervalForRequest = 15
        http = URLSession(configuration: settings, delegate: RefuseRedirects(), delegateQueue: nil)
    }

    public func register(name: String, email: String, password: String) async throws {
        var body = ["client_id": config.clientID, "email": email, "password": password]
        if !name.isEmpty { body["name"] = name }
        _ = try await send(json("POST", "/api/v1/auth/register", body))
    }

    /// The authorization code flow with PKCE, in two calls.
    public func signIn(email: String, password: String) async throws -> Tokens {
        let pkce = try PKCE()
        let state = try randomString()
        let data = try await send(json("POST", "/api/v1/oauth/authorize", [
            "client_id": config.clientID,
            "redirect_uri": config.redirectURI,
            "response_type": "code",
            "state": state,
            "code_challenge": pkce.challenge,
            "code_challenge_method": "S256",
            "email": email,
            "password": password,
        ]))
        let answer = try decode(Envelope<Authorization>.self, data).data
        // state ties the answer to this request; iss (RFC 9207) names the server.
        guard answer.state == state, answer.iss == config.issuer else { throw AuthError.responseMismatch }
        return try await token([
            "grant_type": "authorization_code",
            "code": answer.code,
            "redirect_uri": config.redirectURI,
            "code_verifier": pkce.verifier,
        ])
    }

    public func refresh(_ refreshToken: String) async throws -> Tokens {
        try await token(["grant_type": "refresh_token", "refresh_token": refreshToken])
    }

    public func profile(accessToken: String) async throws -> Profile {
        var request = URLRequest(url: endpoint("/api/v1/users/me"))
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        return try decode(Envelope<Profile>.self, try await send(request)).data
    }

    public func signOut(refreshToken: String) async throws {
        _ = try await send(json("POST", "/api/v1/auth/logout",
                                ["client_id": config.clientID, "refresh_token": refreshToken]))
    }

    // MARK: - Requests

    private func endpoint(_ path: String) -> URL { config.url.appending(path: path) }

    private func json(_ method: String, _ path: String, _ body: [String: String]) throws -> URLRequest {
        var request = URLRequest(url: endpoint(path))
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(body)
        return request
    }

    /// The token endpoint speaks standard OAuth 2.0: a form in, plain JSON out.
    private func token(_ fields: [String: String]) async throws -> Tokens {
        var request = URLRequest(url: endpoint("/api/v1/oauth/token"))
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = formEncode(fields.merging(["client_id": config.clientID]) { old, _ in old })
        let answer = try decode(TokenAnswer.self, try await send(request))
        return Tokens(accessToken: answer.access_token, refreshToken: answer.refresh_token,
                      expiresAt: Date(timeIntervalSinceNow: answer.expires_in))
    }

    private func send(_ request: URLRequest) async throws -> Data {
        let (data, response) = try await http.data(for: request)
        guard let status = (response as? HTTPURLResponse)?.statusCode else { throw AuthError.invalidResponse }
        guard (200..<300).contains(status) else { throw ChabiError(status: status, code: errorCode(in: data)) }
        return data
    }

    private func decode<T: Decodable>(_ type: T.Type, _ data: Data) throws -> T {
        // The decoder's own error can quote the response, which may hold tokens.
        do { return try JSONDecoder().decode(type, from: data) } catch { throw AuthError.invalidResponse }
    }
}

/// Encodes everything except RFC 3986 unreserved characters, so "+" and "&"
/// inside a value survive.
func formEncode(_ fields: [String: String]) -> Data {
    let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
    func escape(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: allowed) ?? "" }
    return Data(fields.map { "\(escape($0.key))=\(escape($0.value))" }.joined(separator: "&").utf8)
}

/// Chabi's API answers {"error": {"code": …}}; the token endpoint {"error": "…"}.
func errorCode(in data: Data) -> String {
    struct Nested: Decodable { struct Detail: Decodable { let code: String }; let error: Detail }
    struct Flat: Decodable { let error: String }
    let decoder = JSONDecoder()
    return (try? decoder.decode(Nested.self, from: data).error.code)
        ?? (try? decoder.decode(Flat.self, from: data).error)
        ?? "unexpected_response"
}

private struct Envelope<T: Decodable>: Decodable { let data: T }
private struct Authorization: Decodable { let code, state, iss: String }
private struct TokenAnswer: Decodable {
    let access_token, refresh_token: String
    let expires_in: TimeInterval
}

/// Chabi never redirects. Following one could resend a password or a token to
/// another server.
private final class RefuseRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(_: URLSession, task _: URLSessionTask, willPerformHTTPRedirection _: HTTPURLResponse,
                    newRequest _: URLRequest) async -> URLRequest? { nil }
}
