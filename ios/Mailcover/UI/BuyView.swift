import SwiftUI

struct BuyView: View {
    @Environment(AppModel.self) private var model
    @State private var package = 20
    @State private var voucher: Vault.Voucher?

    var body: some View {
        Form {
            Section {
                Picker("Package", selection: $package) {
                    Text("20 aliases · €5").tag(20)
                    Text("100 aliases · €15").tag(100)
                }
                .pickerStyle(.inline)
                .labelsHidden()
            } footer: {
                Text("Paid once, in Monero. Each alias forwards for as long as you keep it.")
            }
            Section {
                Button {
                    Task { voucher = await model.buy(package) }
                } label: {
                    HStack {
                        Text("Get payment details")
                        Spacer()
                        if model.busy { ProgressView() }
                    }
                }
                .disabled(model.busy)
            } footer: {
                Text("You get a voucher and a Monero address. The voucher is saved on this phone. We see that a voucher was paid, not by whom.")
            }
        }
        .navigationTitle("Buy aliases")
        .navigationDestination(item: $voucher) { VoucherView(voucher: $0) }
    }
}

/// A bought voucher: pay it, then redeem it.
struct VoucherView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openURL) private var openURL
    @Environment(\.dismiss) private var dismiss
    var voucher: Vault.Voucher
    @State private var noWallet = false

    private var uri: URL? { URL(string: "monero:\(voucher.moneroAddress)?tx_amount=\(voucher.xmr)") }

    var body: some View {
        Form {
            Section {
                VStack(spacing: 16) {
                    if let uri { QRCodeView(text: uri.absoluteString).frame(width: 220, height: 220) }
                    Button {
                        guard let uri else { return }
                        openURL(uri) { accepted in noWallet = !accepted }
                    } label: {
                        Label("Open wallet", systemImage: "arrow.up.forward.app").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.glassProminent)
                    .controlSize(.large)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
            } footer: {
                if noWallet {
                    Text("No Monero wallet app found. Scan the code with your wallet, or copy amount and address below.")
                } else {
                    Text("Pay exactly this amount. It counts after 3 confirmations, about 6 minutes.")
                }
            }

            Section("Payment") {
                CopyRow(title: "Amount", value: voucher.xmr + " XMR", copy: voucher.xmr)
                CopyRow(title: "Address", value: voucher.moneroAddress, monospaced: true)
            }

            Section {
                CopyRow(title: "Voucher", value: voucher.code, monospaced: true)
            } footer: {
                Text("Saved on this phone. It is the only proof of payment and is valid for 90 days after paying.")
            }

            Section {
                Button {
                    Task { if await model.redeem(voucher.code) { dismiss() } }
                } label: {
                    HStack {
                        Text(voucher.redeemed ? "Redeemed" : "I've paid: redeem now")
                        Spacer()
                        if model.busy { ProgressView() }
                    }
                }
                .disabled(model.busy || voucher.redeemed)
            }
        }
        .navigationTitle("\(voucher.package) aliases")
        .navigationBarTitleDisplayMode(.inline)
    }
}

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
                Text("The first voucher creates your account. Later ones add aliases to it.")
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
