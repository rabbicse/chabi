import ChabiAuth
import SwiftUI

@main
struct ChabiDemoApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            NavigationStack {
                switch model.screen {
                case .loading: ProgressView()
                case .notConfigured(let reason):
                    ContentUnavailableView("Not configured", systemImage: "key.slash", description: Text(reason))
                case .signedOut: SignInView()
                case .signedIn: ProfileView()
                }
            }
            .environment(model)
            .task { await model.start() }
        }
    }
}
