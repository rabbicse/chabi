import CryptoKit
import Foundation
import Security

/// A one-time secret for a single sign-in (RFC 7636). Only its SHA-256, the
/// challenge, is sent with the credentials; the verifier redeems the code.
struct PKCE: Sendable {
    let verifier: String
    var challenge: String { Data(SHA256.hash(data: Data(verifier.utf8))).base64URL }

    init(verifier: String) { self.verifier = verifier }
    init() throws { verifier = try randomString() }
}

/// 32 bytes from the system's secure generator, base64url-encoded (43 characters).
func randomString() throws -> String {
    var bytes = [UInt8](repeating: 0, count: 32)
    guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
        throw AuthError.randomUnavailable
    }
    return Data(bytes).base64URL
}

extension Data {
    var base64URL: String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
