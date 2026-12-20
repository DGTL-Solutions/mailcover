import SwiftUI

struct RedeemView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var code = ""

    var body: some View {
        Form {
            Section {
                TextField("Voucher", text: $code)
                    .font(.body.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            } footer: {
                Text("The first voucher creates your account. Later ones add credits to it.")
            }
            Section {
                Button {
                    Task { if await model.redeem(code) { dismiss() } }
                } label: {
                    HStack {
                        Text("Redeem")
                        Spacer()
                        if model.busy { ProgressView() }
                    }
                }
                .disabled(code.isEmpty || model.busy)
                PasteButton(payloadType: String.self) { code = $0.first?.trimmingCharacters(in: .whitespacesAndNewlines) ?? code }
            }
        }
        .navigationTitle("Redeem a voucher")
    }
}

/// This phone joins an account that already exists on a computer or another phone.
struct JoinView: View {
    @Environment(AppModel.self) private var model
    @State private var code = ""

    var body: some View {
        Form {
            Section {
                VStack(alignment: .leading, spacing: 8) {
                    Text("On the device that has your account, run:")
                    Text("ssh \(Server.host) link").font(.body.monospaced()).textSelection(.enabled)
                    Text("or, in the app there: Account › Add a device.")
                }
                .foregroundStyle(.secondary)
            }
            Section {
                TextField("Code", text: $code)
                    .font(.body.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button {
                    Task { _ = await model.link(code) }
                } label: {
                    HStack {
                        Text("Add this phone")
                        Spacer()
                        if model.busy { ProgressView() }
                    }
                }
                .disabled(code.isEmpty || model.busy)
            } footer: {
                Text("The code works once, for 10 minutes. This phone keeps its own key; you can remove it later from any device.")
            }
        }
        .navigationTitle("Use an existing account")
    }
}
