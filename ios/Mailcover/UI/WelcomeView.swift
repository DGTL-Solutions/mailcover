import SwiftUI

/// No account for this phone's key yet: buy, redeem a voucher, or join an account from another device.
struct WelcomeView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 28) {
                    VStack(alignment: .leading, spacing: 10) {
                        Image(systemName: "envelope.badge.shield.half.filled")
                            .font(.system(size: 44))
                            .foregroundStyle(.tint)
                        Text("Email aliases we know nothing about.")
                            .font(.largeTitle.bold())
                        Text("One address per shop. Mail lands in your inbox. Delete it when it gets annoying.")
                            .foregroundStyle(.secondary)
                    }

                    VStack(alignment: .leading, spacing: 14) {
                        Point(icon: "key", text: "This phone makes its own key. The key is your account: no email, no password.")
                        Point(icon: "lock", text: "Your aliases are listed only here, on this phone. We keep no list.")
                        Point(icon: "eurosign.circle", text: "€5 for 20 aliases, €15 for 100. Once, paid in Monero.")
                    }

                    VStack(spacing: 12) {
                        NavigationLink { BuyView() } label: {
                            Text("Buy aliases").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.glassProminent)
                        .controlSize(.large)

                        NavigationLink { RedeemView() } label: {
                            Text("I have a voucher").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.glass)
                        .controlSize(.large)

                        NavigationLink { JoinView() } label: {
                            Text("Use my account from another device").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderless)
                        .padding(.top, 4)
                    }

                    if !model.vault.vouchers.filter({ !$0.redeemed }).isEmpty {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Bought on this phone").font(.headline)
                            ForEach(model.vault.vouchers.filter { !$0.redeemed }) { v in
                                NavigationLink { VoucherView(voucher: v) } label: {
                                    LabeledContent("\(v.package) aliases", value: v.created.formatted(date: .abbreviated, time: .shortened))
                                }
                            }
                        }
                    }
                }
                .padding(24)
            }
            .refreshable { await model.refresh() }
        }
    }
}

private struct Point: View {
    var icon: String
    var text: LocalizedStringKey

    var body: some View {
        Label { Text(text).foregroundStyle(.secondary) } icon: { Image(systemName: icon).foregroundStyle(.tint) }
    }
}
