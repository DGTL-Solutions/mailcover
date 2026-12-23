import MessageUI
import SwiftUI

struct AccountView: View {
    @Environment(AppModel.self) private var model
    @State private var confirming = false
    @State private var addingConfirmed = false
    @State private var confirmedElsewhere = ""
    @State private var deleting = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledContent("Credits", value: "\(model.status.credits)")
                    if let until = model.status.pullUntil { LabeledContent("Pull", value: String(localized: "until \(until)")) }
                    NavigationLink("Buy aliases") { BuyPage() }
                } footer: {
                    Text("One credit makes one alias.")
                }

                Section {
                    ForEach(model.vault.addresses) { a in
                        HStack {
                            Text(a.email)
                            Spacer()
                            if !a.confirmed {
                                NavigationLink("Waiting") { ConfirmAddressView(pending: a.email) }
                                    .foregroundStyle(.orange)
                                    .fixedSize()
                            }
                        }
                        .swipeActions {
                            Button("Remove", role: .destructive) { Task { await model.forget(a) } }
                        }
                    }
                    if model.status.addresses < model.status.maxAddresses {
                        Button("Confirm an address") { confirming = true }
                    }
                    if model.status.addresses > model.confirmedAddresses.count {
                        Button("Add an address confirmed on another device") { addingConfirmed = true }
                    }
                } header: {
                    Text("Your addresses")
                } footer: {
                    Text("\(model.status.addresses) of \(model.status.maxAddresses) confirmed. We store them only as a salted hash, so the list lives here.")
                }

                Section {
                    NavigationLink("Add a device") { AddDeviceView() }
                    NavigationLink("Devices (\(model.status.devices))") { DevicesView() }
                } header: {
                    Text("Devices")
                } footer: {
                    Text("Each device has its own key. A new phone joins with a code from this one.")
                }

                Section {
                    NavigationLink("Bitwarden and other password managers") { PasswordManagerView() }
                } header: {
                    Text("Password manager")
                } footer: {
                    Text("Let Bitwarden make the alias while you sign up somewhere.")
                }

                Section {
                    ShareLink("Export my list", item: model.vault.export)
                } footer: {
                    Text("Your aliases are kept only on this phone, not in iCloud or backups. Export them to keep a copy.")
                }

                Section("About") {
                    Link("Source code", destination: URL(string: "https://github.com/DGTL-Solutions/mailcover")!)
                    Link("Privacy", destination: URL(string: "https://mailcover.de/datenschutz")!)
                    if let key = try? Identity.key() {
                        LabeledContent("This device's key") {
                            Text(SSHClient.fingerprint(key.publicKey)).font(.caption.monospaced()).textSelection(.enabled)
                        }
                    }
                }

                Section {
                    Button(role: .destructive) { deleting = true } label: {
                        HStack {
                            Text("Delete all data")
                            Spacer()
                            if model.busy { ProgressView() }
                        }
                    }
                    .disabled(model.busy)
                }
            }
            .navigationTitle("Settings")
            .confirmationDialog("Delete all data?", isPresented: $deleting, titleVisibility: .visible) {
                Button("Delete everything", role: .destructive) { Task { _ = await model.deleteAll() } }
            } message: {
                Text("Deletes everything under your key: credits, pull time, confirmed addresses, linked devices, the aliases on this iPhone, its mail and the key itself. Nothing is refunded. This can't be undone.")
            }
            .refreshable { await model.refresh() }
            .sheet(isPresented: $confirming) { NavigationStack { ConfirmAddressView() } }
            .alert("Address confirmed on another device", isPresented: $addingConfirmed) {
                TextField("you@example.com", text: $confirmedElsewhere)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.emailAddress)
                Button("Add") { model.addConfirmed(confirmedElsewhere); confirmedElsewhere = "" }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("New aliases can forward to it from this phone.")
            }
        }
    }
}

struct BuyPage: View {
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                BuyCreditsView(note: "Paid once, through Apple, and added to this account. Apple knows who paid; we only learn that a package was paid, not by whom. One credit per alias. Up to 20 new aliases a day.")
            }
            .padding(24)
        }
        .navigationTitle("Buy aliases")
    }
}

/// Confirms an address: the server gives a one-time recipient and subject, the person sends that email from the
/// address. Mail opens with everything filled in.
struct ConfirmAddressView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @State var pending: String?
    @State private var email = ""
    @State private var mail: Server.Confirmation?
    @State private var composing = false
    @State private var notYet = false

    var body: some View {
        Form {
            if let pending {
                Section {
                    Text("Send the email from **\(pending)**, then check here. It counts within 30 minutes of asking.")
                    if let mail {
                        CopyRow(title: "To", value: mail.to, monospaced: true)
                        CopyRow(title: "Subject", value: mail.subject, monospaced: true)
                        Button("Open the email again") { open(mail) }
                    }
                }
                Section {
                    Button {
                        Task {
                            if await model.checkConfirmation(pending) { dismiss() } else { notYet = true }
                        }
                    } label: {
                        HStack {
                            Text("Check")
                            Spacer()
                            if model.busy { ProgressView() }
                        }
                    }
                } footer: {
                    if notYet { Text("Not there yet. Mail can take a minute; check again shortly.") }
                }
            } else {
                Section {
                    TextField("you@example.com", text: $email)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.emailAddress)
                        .autocorrectionDisabled()
                        .textContentType(.emailAddress)
                } footer: {
                    Text("Aliases will forward here. You confirm it by sending one email from it, which Mail prepares for you.")
                }
                Section {
                    Button {
                        Task {
                            let address = email.trimmingCharacters(in: .whitespaces).lowercased()
                            guard let c = await model.confirm(address) else { return }
                            mail = c
                            pending = address
                            open(c)
                        }
                    } label: {
                        HStack {
                            Text("Write the email")
                            Spacer()
                            if model.busy { ProgressView() }
                        }
                    }
                    .disabled(!Server.looksLikeEmail(email.trimmingCharacters(in: .whitespaces)) || model.busy)
                }
            }
        }
        .navigationTitle("Confirm an address")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Close", role: .close) { dismiss() } }
        }
        .sheet(isPresented: $composing) {
            if let mail { MailComposer(to: mail.to, subject: mail.subject).ignoresSafeArea() }
        }
    }

    private func open(_ mail: Server.Confirmation) {
        if MFMailComposeViewController.canSendMail() {
            composing = true
        } else if let url = URL(string: "mailto:\(mail.to)?subject=\(mail.subject.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? "")") {
            openURL(url)
        }
    }
}

struct AddDeviceView: View {
    @Environment(AppModel.self) private var model
    @State private var code: String?

    var body: some View {
        Form {
            if let code {
                Section {
                    CopyRow(title: "Code", value: code, monospaced: true)
                } footer: {
                    Text("On the new phone: mailcover › Use my account from another device. On a computer: ssh \(Server.host) link \(code). Valid once, for 10 minutes.")
                }
            } else {
                Section {
                    Button {
                        Task { code = await model.newLinkCode() }
                    } label: {
                        HStack {
                            Text("Make a code")
                            Spacer()
                            if model.busy { ProgressView() }
                        }
                    }
                } footer: {
                    Text("The new device gets its own key and the same account: same credits, same addresses.")
                }
            }
        }
        .navigationTitle("Add a device")
    }
}

struct DevicesView: View {
    @Environment(AppModel.self) private var model
    @State private var devices: [Server.Device] = []
    @State private var removing: Server.Device?

    var body: some View {
        List(devices) { d in
            LabeledContent {
                if d.current { Text("This phone") }
            } label: {
                Text(d.token ? "API token \(d.number)" : "Device \(d.number)")
                Text(d.label).font(.caption.monospaced())
            }
            .swipeActions {
                if !d.current { Button("Remove", role: .destructive) { removing = d } }
            }
        }
        .navigationTitle("Devices")
        .task { devices = await model.devices() }
        .refreshable { devices = await model.devices() }
        .confirmationDialog(removing?.token == true ? "Remove API token \(removing?.number ?? 0)?" : "Remove device \(removing?.number ?? 0)?",
                            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                            titleVisibility: .visible) {
            Button("Remove", role: .destructive) {
                guard let d = removing else { return }
                Task {
                    await model.revoke(d)
                    devices = await model.devices()
                }
            }
        } message: {
            Text(removing?.token == true ? "Your password manager can no longer make aliases with it. Aliases keep forwarding."
                 : "Its key stops working at once. Aliases keep forwarding.")
        }
    }
}
