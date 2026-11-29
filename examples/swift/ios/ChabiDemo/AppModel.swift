import ChabiAuth
import Foundation
import Observation

@MainActor @Observable
final class AppModel {
    enum Screen { case loading, notConfigured(String), signedOut, signedIn }

    private(set) var screen = Screen.loading
    private(set) var profile: Profile?
    private(set) var message: String?
    private(set) var isBusy = false
    private var session: AuthSession?

    func start() async {
        guard session == nil else { return }
        do {
            let session = AuthSession(api: ChabiAPI(try loadConfiguration()),
                                      store: KeychainStore(service: "com.example.chabi-demo"))
            self.session = session
            guard try await session.hasSession() else { return screen = .signedOut }
            screen = .signedIn
            await loadProfile()
        } catch AuthError.invalidConfiguration(let reason) {
            screen = .notConfigured(reason)
        } catch {
            screen = .signedOut
            message = text(for: error)
        }
    }

    func signIn(email: String, password: String) async {
        await run { try await self.finishSignIn($0, email, password) }
    }

    func register(name: String, email: String, password: String) async {
        await run { session in
            try await session.register(name: name, email: email, password: password)
            try await self.finishSignIn(session, email, password)
        }
    }

    func loadProfile() async {
        await run { self.profile = try await $0.profile() }
    }

    func signOut() async {
        await run { session in
            defer {
                self.profile = nil
                self.screen = .signedOut
            }
            try await session.signOut()
        }
    }

    func clearMessage() { message = nil }

    private func finishSignIn(_ session: AuthSession, _ email: String, _ password: String) async throws {
        try await session.signIn(email: email, password: password)
        screen = .signedIn
        profile = try await session.profile()
    }

    private func run(_ action: (AuthSession) async throws -> Void) async {
        guard let session, !isBusy else { return }
        isBusy = true
        message = nil
        defer { isBusy = false }
        do {
            try await action(session)
        } catch {
            if error as? AuthError == .signedOut {
                profile = nil
                screen = .signedOut
            }
            message = text(for: error)
        }
    }

    private func loadConfiguration() throws -> Configuration {
        guard let url = Bundle.main.url(forResource: "Chabi", withExtension: "plist"),
              let values = try? PropertyListDecoder().decode([String: String].self, from: Data(contentsOf: url))
        else {
            throw AuthError.invalidConfiguration("Copy Chabi.example.plist to ChabiDemo/Chabi.plist, set the client ID and build again.")
        }
        return try Configuration(url: values["CHABI_URL"] ?? "", issuer: values["CHABI_ISSUER"] ?? "",
                                 clientID: values["CHABI_CLIENT_ID"] ?? "", redirectURI: values["CHABI_REDIRECT_URI"] ?? "")
    }

    /// Messages depend on stable error codes; server text is never shown.
    private func text(for error: any Error) -> String {
        switch error {
        case let error as ChabiError:
            switch error.code {
            case "invalid_credentials": "Wrong email or password."
            case "email_taken": "An account with this email already exists."
            case "validation_failed": "Check the email address, and choose a longer, less common password."
            case "account_locked": "Too many attempts. Try again later."
            case "account_disabled": "This account is disabled."
            case "email_not_verified": "Verify your email address, then sign in."
            case "rate_limited": "Too many requests. Wait a moment and try again."
            default: "Chabi refused the request (\(error.code))."
            }
        case AuthError.signedOut: "Your session has ended. Sign in again."
        case AuthError.responseMismatch: "The sign-in response did not match. Check CHABI_ISSUER."
        case AuthError.keychain: "Could not use the Keychain on this device."
        case is URLError: "Could not reach Chabi. Check your connection."
        default: "Something went wrong. Try again."
        }
    }
}
