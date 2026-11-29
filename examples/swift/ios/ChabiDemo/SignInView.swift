import SwiftUI

struct SignInView: View {
    @Environment(AppModel.self) private var model
    @State private var creatingAccount = false
    @State private var name = ""
    @State private var email = ""
    @State private var password = ""

    var body: some View {
        Form {
            Section {
                if creatingAccount {
                    TextField("Name (optional)", text: $name).textContentType(.name)
                }
                TextField("Email", text: $email)
                    .textContentType(.username)
                    .keyboardType(.emailAddress)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                SecureField("Password", text: $password)
                    .textContentType(creatingAccount ? .newPassword : .password)
            } footer: {
                if let message = model.message { Text(message).foregroundStyle(.red) }
            }
            Section {
                Button(creatingAccount ? "Create account" : "Sign in") { Task { await submit() } }
                    .disabled(model.isBusy || email.isEmpty || password.isEmpty)
                Button(creatingAccount ? "I already have an account" : "Create an account") {
                    creatingAccount.toggle()
                    password = ""
                    model.clearMessage()
                }
                .disabled(model.isBusy)
            }
        }
        .navigationTitle(creatingAccount ? "Create account" : "Sign in")
    }

    private func submit() async {
        let entered = password
        password = "" // do not keep it in the form longer than needed
        if creatingAccount {
            await model.register(name: name, email: email, password: entered)
        } else {
            await model.signIn(email: email, password: entered)
        }
    }
}
