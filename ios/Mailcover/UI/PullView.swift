import SwiftUI

/// The Pull tab: what pull is and how to get it, or the mail fetched to this phone.
struct PullView: View {
    @Environment(AppModel.self) private var model
    @Environment(Router.self) private var router
    @State private var pull = PullModel.shared
    @State private var path: [Inbox.Item] = []
    @State private var creating = false
    @State private var search = ""

    private var shown: [Inbox.Item] {
        guard !search.isEmpty else { return pull.items }
        return pull.items.filter {
            $0.subject.localizedCaseInsensitiveContains(search) || $0.from.localizedCaseInsensitiveContains(search)
        }
    }

    var body: some View {
        NavigationStack(path: $path) {
            Group {
                if model.pullActive || !pull.items.isEmpty {
                    inbox
                } else {
                    PullIntroView()
                }
            }
            .navigationTitle("Pull")
            .navigationDestination(for: Inbox.Item.self) { MailView(item: $0) }
            .toolbar {
                if model.pullActive {
                    ToolbarItem(placement: .primaryAction) {
                        Button("New pull alias", systemImage: "plus") { creating = true }
                    }
                }
                if model.status.pullUntil != nil {
                    ToolbarItem(placement: .secondaryAction) {
                        NavigationLink { PullSettingsView() } label: { Label("Settings", systemImage: "gearshape") }
                    }
                }
            }
            .sheet(isPresented: $creating) { NewAliasView(pull: true) }
        }
        .task(id: model.status.pullKey) { await pull.fetch(model) }
        .onChange(of: router.mail, initial: true) { _, id in
            guard let id else { return }
            router.mail = nil
            pull.reload(model)
            if let item = pull.items.first(where: { $0.id == id }) { path = [item] }
        }
    }

    private var inbox: some View {
        List {
            if model.status.pullKey != .thisDevice && model.pullActive {
                Section { KeyElsewhereView() }
            }
            ForEach(shown) { item in
                NavigationLink(value: item) { MailRow(item: item) }
                    .swipeActions {
                        Button("Delete", systemImage: "trash", role: .destructive) { pull.delete([item.id]) }
                    }
            }
        }
        .overlay {
            if pull.items.isEmpty && model.status.pullKey == .thisDevice {
                ContentUnavailableView {
                    Label { Text("No mail yet") } icon: { PullGlyph().frame(height: 44) }
                } description: {
                    Text("Mail to your pull aliases is encrypted to this iPhone the moment it arrives. Pull down to fetch.")
                } actions: {
                    Button("New pull alias") { creating = true }
                        .buttonStyle(.mono)
                        .frame(maxWidth: 240)
                }
            } else if !search.isEmpty && shown.isEmpty {
                ContentUnavailableView.search(text: search)
            }
        }
        .searchable(text: $search, prompt: "Sender or subject")
        .refreshable { await pull.fetch(model) }
    }
}

private struct MailRow: View {
    var item: Inbox.Item

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Circle()
                .fill(item.read ? Color.clear : Color.accentColor)
                .frame(width: 8, height: 8)
                .padding(.top, 6)
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline) {
                    Text(item.from.isEmpty ? String(localized: "Unknown sender") : Mail.displayName(item.from))
                        .fontWeight(item.read ? .regular : .semibold)
                        .lineLimit(1)
                    Spacer()
                    Text(item.received, format: .relative(presentation: .named, unitsStyle: .abbreviated))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Text(item.subject.isEmpty ? String(localized: "(no subject)") : item.subject)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
        }
    }
}

/// Another device holds the pull key: new mail is encrypted to it, this phone can't read it.
private struct KeyElsewhereView: View {
    @Environment(AppModel.self) private var model
    @State private var confirming = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(model.status.pullKey == .none ? "No device reads pull mail right now" : "Pull mail is read on another device")
                .font(.headline)
            Text(model.status.pullKey == .none
                 ? "New mail waits at the sender until a device takes the key."
                 : "It is encrypted to that device's key, so this iPhone can't open it.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Button("Read pull mail on this iPhone") { confirming = true }
                .buttonStyle(.mono)
        }
        .padding(.vertical, 6)
        .confirmationDialog("Read pull mail on this iPhone?", isPresented: $confirming, titleVisibility: .visible) {
            Button("Use this iPhone") { Task { await PullModel.shared.takeKey(model) } }
        } message: {
            Text("New pull mail will be encrypted to this iPhone. Mail that is already waiting stays readable only on the other device.")
        }
    }
}

/// Pull before it is bought: what it does, in the website's words, and the purchase.
struct PullIntroView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                PullGlyph(lineWidth: 1.4)
                    .frame(height: 54)
                    .padding(.bottom, 18)
                Text("Mail that never leaves us readable.")
                    .font(.system(size: 26, weight: .semibold))
                    .tracking(-0.4)
                Text("Pull aliases don't forward. Mail is encrypted to this iPhone the moment it arrives, and only this iPhone can open it.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .padding(.top, 6)

                VStack(alignment: .leading, spacing: 6) {
                    IntroPoint(title: "No address of yours.", text: "Nothing is forwarded, so no inbox is named anywhere.")
                    IntroPoint(title: "Encrypted on arrival.", text: "The server holds only ciphertext, for 72 hours at most.")
                    IntroPoint(title: "Fetched, then deleted.", text: "This app picks it up and the server forgets it.")
                    IntroPoint(title: "Notifications if you want.", text: "Sender and subject are decrypted here, never by Apple or us.")
                }
                .font(.subheadline)
                .padding(.top, 22)

                VStack(spacing: 8) {
                    BuyPullButton()
                    NavigationLink { RedeemView() } label: { Text("Redeem a pull voucher") }
                        .buttonStyle(.monoOutline)
                    Text(model.status.pullUntil == nil
                         ? "One year, 20 pull aliases included. It does not renew by itself."
                         : "Your pull year ended. A new one keeps your pull aliases. It does not renew by itself.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(.top, 26)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 12)
            .frame(maxWidth: 560)
            .frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
    }
}

private struct IntroPoint: View {
    var title: LocalizedStringKey
    var text: LocalizedStringKey

    var body: some View {
        Text("\(Text(title).foregroundStyle(.primary).fontWeight(.semibold)) \(Text(text))")
            .foregroundStyle(.secondary)
    }
}

struct PullSettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var pull = PullModel.shared
    @State private var confirming = false

    var body: some View {
        @Bindable var pull = pull
        Form {
            Section {
                if let until = model.status.pullUntil {
                    LabeledContent(model.pullActive ? "Active until" : "Ended", value: until)
                }
                LabeledContent("Waiting on the server", value: "\(model.status.pullWaiting)")
                if model.status.pullKey == .thisDevice {
                    Button {
                        Task { await pull.fetch(model) }
                    } label: {
                        HStack {
                            Text("Fetch now")
                            Spacer()
                            if pull.fetching { ProgressView() }
                        }
                    }
                    .disabled(pull.fetching)
                }
            } footer: {
                Text("Mail not fetched within 72 hours is deleted on the server.")
            }

            Section {
                Toggle("Notify me of new mail", isOn: Binding(get: { pull.notify }, set: { on in
                    Task { await pull.setNotify(on, model) }
                }))
                .disabled(model.status.pullKey != .thisDevice)
                if pull.notify {
                    Picker("Show", selection: $pull.preview) {
                        Text("Sender and subject").tag(PullSettings.Preview.full)
                        Text("Only “New mail”").tag(PullSettings.Preview.hidden)
                    }
                }
            } header: {
                Text("Notifications")
            } footer: {
                Text("We send Apple only a wake-up with no content. This iPhone then fetches the mail, decrypts it and writes the notification itself. Apple and we learn only that mail arrived, and when.")
            }

            Section {
                switch model.status.pullKey {
                case .thisDevice:
                    Label("This iPhone reads your pull mail", systemImage: "checkmark.seal")
                case .otherDevice, .none:
                    Button("Read pull mail on this iPhone") { confirming = true }
                }
            } header: {
                Text("Key")
            } footer: {
                Text("Pull mail is encrypted to one device's key. Only that device can open it.")
            }

            Section {
                BuyPullButton(title: model.pullActive ? "Add a year" : "Get Pull for a year")
                    .listRowInsets(EdgeInsets(top: 12, leading: 16, bottom: 12, trailing: 16))
                NavigationLink("Redeem a pull voucher") { RedeemView() }
            } footer: {
                Text("Each year adds 20 pull aliases. Pull does not renew by itself.")
            }
        }
        .navigationTitle("Pull")
        .navigationBarTitleDisplayMode(.inline)
        .refreshable { await model.refresh() }
        .confirmationDialog("Read pull mail on this iPhone?", isPresented: $confirming, titleVisibility: .visible) {
            Button("Use this iPhone") { Task { await pull.takeKey(model) } }
        } message: {
            Text("New pull mail will be encrypted to this iPhone. Mail that is already waiting stays readable only on the other device.")
        }
    }
}
