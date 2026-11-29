import SwiftUI

struct ProfileView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        List {
            if let profile = model.profile {
                Section("Profile") {
                    LabeledContent("Email", value: profile.email)
                    if let name = profile.name, !name.isEmpty { LabeledContent("Name", value: name) }
                    LabeledContent("Roles", value: list(profile.roles))
                    LabeledContent("Permissions", value: list(profile.permissions))
                }
            }
            if let message = model.message {
                Text(message).foregroundStyle(.red)
            }
            Section {
                Button("Reload") { Task { await model.loadProfile() } }
                Button("Sign out", role: .destructive) { Task { await model.signOut() } }
            }
            .disabled(model.isBusy)
        }
        .navigationTitle("Chabi demo")
        .overlay { if model.isBusy && model.profile == nil { ProgressView() } }
    }

    private func list(_ values: [String]?) -> String {
        guard let values, !values.isEmpty else { return "none" }
        return values.joined(separator: ", ")
    }
}
