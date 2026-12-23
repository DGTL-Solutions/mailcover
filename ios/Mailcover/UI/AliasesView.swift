import StoreKit
import SwiftUI

struct AliasesView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.requestReview) private var requestReview
    @State private var search = ""
    @State private var creating = false
    @State private var deleting: Vault.Alias?

    private var shown: [Vault.Alias] {
        guard !search.isEmpty else { return model.vault.aliases }
        return model.vault.aliases.filter { $0.label.localizedCaseInsensitiveContains(search) || $0.address.localizedCaseInsensitiveContains(search) }
    }

    var body: some View {
        NavigationStack {
            List {
                ForEach(shown) { alias in
                    NavigationLink(value: alias) { AliasRow(alias: alias) }
                        .swipeActions {
                            Button("Delete", systemImage: "trash", role: .destructive) { deleting = alias }
                        }
                        .contextMenu {
                            Button("Copy", systemImage: "doc.on.doc") { UIPasteboard.general.string = alias.address }
                            Button("Delete", systemImage: "trash", role: .destructive) { deleting = alias }
                        }
                }
            }
            .overlay {
                if model.vault.aliases.isEmpty {
                    VStack(spacing: 28) {
                        HeroView(target: model.confirmedAddresses.first ?? "you@example.com")
                        VStack(spacing: 6) {
                            Text("No aliases yet").font(.headline)
                            Text("Make one for the next shop, newsletter or sign-up. It forwards to your inbox.")
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                        }
                        Button("New alias") { creating = true }
                            .buttonStyle(.mono)
                            .frame(maxWidth: 240)
                    }
                    .padding(32)
                } else if shown.isEmpty {
                    ContentUnavailableView.search(text: search)
                }
            }
            .searchable(text: $search, prompt: "Label or alias")
            .navigationTitle("Aliases")
            .navigationDestination(for: Vault.Alias.self) { AliasDetail(alias: $0) }
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button("New alias", systemImage: "plus") { creating = true }
                }
            }
            .sheet(isPresented: $creating, onDismiss: askForReview) { NewAliasView() }
            .confirmationDialog("Delete \(deleting?.label.isEmpty == false ? deleting!.label : String(localized: "this alias"))?",
                                isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
                                titleVisibility: .visible) {
                Button("Delete", role: .destructive) {
                    if let a = deleting { Task { await model.delete(a) } }
                }
            } message: {
                Text("Mail to it bounces from then on. This can't be undone, and the credit is not returned.")
            }
            .refreshable { await model.refresh() }
        }
    }

    /// From the third alias on the app is in real use. iOS decides whether and how often it really asks.
    private func askForReview() {
        if !model.demo && model.vault.aliases.count >= 3 { requestReview() }
    }
}

private struct AliasRow: View {
    var alias: Vault.Alias

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(alias.label.isEmpty ? String(localized: "No label") : alias.label)
                .foregroundStyle(alias.label.isEmpty ? .secondary : .primary)
            Text(alias.address)
                .font(.footnote.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }
}

private struct AliasDetail: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    var alias: Vault.Alias
    @State private var label = ""
    @State private var confirmDelete = false

    var body: some View {
        Form {
            Section {
                TextField("Label, e.g. the shop", text: $label)
                    .onSubmit { model.rename(alias, to: label) }
            }
            Section {
                CopyRow(title: "Alias", value: alias.address, monospaced: true)
                LabeledContent("Forwards to", value: alias.forwardsTo)
                LabeledContent("Made", value: alias.created.formatted(date: .abbreviated, time: .omitted))
                ShareLink(item: alias.address)
            }
            Section {
                Button("Delete alias", role: .destructive) { confirmDelete = true }
            } footer: {
                Text("Mail to it bounces from then on.")
            }
        }
        .navigationTitle(alias.label.isEmpty ? "Alias" : alias.label)
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { label = alias.label }
        .onDisappear { if label != alias.label { model.rename(alias, to: label) } }
        .confirmationDialog("Delete this alias?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete", role: .destructive) {
                Task {
                    await model.delete(alias)
                    dismiss()
                }
            }
        } message: {
            Text("Mail to it bounces from then on. This can't be undone.")
        }
    }
}

struct NewAliasView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    /// From the Control Center, a widget or a quick action: make it at once, the label can follow.
    var quick = false
    /// From the Pull tab: a pull alias.
    var pull = false
    @State private var label = ""
    @State private var target = ""
    @State private var made: Vault.Alias?
    @State private var confirming = false

    var body: some View {
        NavigationStack {
            Form {
                if let made {
                    Section {
                        VStack(spacing: 12) {
                            Image(systemName: "checkmark.circle.fill").font(.system(size: 40)).foregroundStyle(.green)
                            Text(made.address)
                                .font(.body.monospaced())
                                .multilineTextAlignment(.center)
                                .textSelection(.enabled)
                            Text("Copied. Paste it where the shop asks for your email.")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                    }
                    if quick {
                        Section {
                            TextField("Label, e.g. the shop", text: $label)
                                .onSubmit { model.rename(made, to: label) }
                        } footer: {
                            Text("Only on this phone. The server never sees it.")
                        }
                    }
                } else if targets.isEmpty {
                    Section {
                        Text("Aliases forward to an address you have confirmed. Confirm yours first: it takes one email.")
                        Button("Confirm an address") { confirming = true }
                    }
                } else {
                    Section {
                        TextField("Label, e.g. the shop", text: $label)
                    } footer: {
                        Text("Only on this phone. The server never sees it.")
                    }
                    if !pull {
                        Section {
                            Picker("Forwards to", selection: $target) {
                                ForEach(targets, id: \.self) { t in
                                    if t == Vault.pull {
                                        Label("Pull: encrypted to this iPhone", systemImage: "arrow.down.circle").tag(t)
                                    } else {
                                        Text(t).tag(t)
                                    }
                                }
                            }
                            .pickerStyle(.inline)
                            .labelsHidden()
                        } header: {
                            Text("Forwards to")
                        }
                    }
                    if target == Vault.pull {
                        Section {
                            Text("Mail to it is not forwarded. It is encrypted on arrival and waits in the Pull tab.")
                                .foregroundStyle(.secondary)
                        }
                    }
                    Section {
                        LabeledContent("Credits left", value: "\(model.status.credits)")
                    }
                }
            }
            .navigationTitle(pull ? "New pull alias" : "New alias")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(made == nil ? "Cancel" : "Done", role: made == nil ? .cancel : nil) {
                        if let made, quick, label != made.label { model.rename(made, to: label) }
                        dismiss()
                    }
                }
                if made == nil && !targets.isEmpty {
                    ToolbarItem(placement: .confirmationAction) {
                        if model.busy {
                            ProgressView()
                        } else {
                            Button("Create", role: .confirm) {
                                Task { made = await model.newAlias(to: target, label: label) }
                            }
                            .disabled(target.isEmpty)
                        }
                    }
                }
            }
            .onAppear { if target.isEmpty { target = pull ? Vault.pull : targets.first ?? "" } }
            .task {
                guard quick, made == nil, !target.isEmpty, !model.busy else { return }
                made = await model.newAlias(to: target, label: "")
            }
            .sheet(isPresented: $confirming) { NavigationStack { ConfirmAddressView() } }
        }
    }

    /// Confirmed addresses, and pull while it is paid for.
    private var targets: [String] {
        if pull { return model.pullActive ? [Vault.pull] : [] }
        return model.confirmedAddresses + (model.pullActive ? [Vault.pull] : [])
    }
}
