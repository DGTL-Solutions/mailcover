import SwiftUI

/// Makes an API token for one confirmed address and shows what goes where in Bitwarden. The token is shown once:
/// the server keeps only a record it cannot read the address from, the phone keeps nothing.
struct PasswordManagerView: View {
    @Environment(AppModel.self) private var model
    @State private var address = ""
    @State private var token: String?

    var body: some View {
        Form {
            if let token {
                Section {
                    CopyRow(title: "API key", value: String(token.prefix(24)) + "…", copy: token, monospaced: true)
                    CopyRow(title: "Email domain", value: Server.domain, monospaced: true)
                    CopyRow(title: "Server URL", value: Server.api, monospaced: true)
                } header: {
                    Text("Paste into Bitwarden")
                } footer: {
                    Text("Shown once. Copy the API key into Bitwarden now: we cannot show it again.")
                }
                steps
            } else if model.confirmedAddresses.isEmpty {
                Section {
                    Text("Confirm an address first. The token makes aliases that forward to it.")
                }
            } else {
                Section {
                    Picker("Forward to", selection: $address) {
                        ForEach(model.confirmedAddresses, id: \.self) { Text($0).tag($0) }
                    }
                    Button {
                        Task { token = await model.newToken(for: address) }
                    } label: {
                        HStack {
                            Text("Make a token")
                            Spacer()
                            if model.busy { ProgressView() }
                        }
                    }
                    .disabled(address.isEmpty || model.busy)
                } footer: {
                    Text("The token can only make aliases to this address. It cannot read the address, list or delete aliases. It counts as one of your devices; remove it there.")
                }
                steps
            }
            Section {
                Text("1Password, Proton Pass, Apple Passwords and most others only work with their own alias service. There, make the alias here or with the widget, and paste it as the username.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Link("More on mailcover.de", destination: URL(string: "https://mailcover.de/#password-managers")!)
            } header: {
                Text("Other password managers")
            }
        }
        .navigationTitle("Password manager")
        .onAppear { if address.isEmpty { address = model.confirmedAddresses.first ?? "" } }
    }

    private var steps: some View {
        Section {
            Text("In Bitwarden: Generator › Username › Forwarded email alias. Service **addy.io**, then fill in the API key, email domain and server URL (self-hosted).")
            Text("Generate: a new alias lands in the username field, forwarding to your address.")
        } header: {
            Text("Bitwarden and Vaultwarden")
        } footer: {
            Text("Bitwarden tells us which website the alias is for. We throw that away unread.")
        }
    }
}
