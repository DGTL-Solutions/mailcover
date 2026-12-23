import DeviceCheck
import SwiftUI

/// No account for this phone's key yet: buy aliases, redeem a voucher, or join an account from another device.
/// Laid out like mailcover.de, and on one screen: a small name, one big line, the moving alias, then the ways in.
struct WelcomeView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    Text("mailcover").font(.headline)
                    Text("Email aliases we know nothing about.")
                        .font(.system(size: 30, weight: .semibold))
                        .tracking(-0.5)
                        .padding(.top, 18)
                    Text("One address per shop. Mail lands in your inbox. Delete it when it gets annoying.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .padding(.top, 6)

                    HeroView().padding(.vertical, 22)

                    VStack(alignment: .leading, spacing: 6) {
                        Point(title: "Your key is your account.", text: "No email, no password.")
                        Point(title: "We keep no list.", text: "Your aliases are listed only on this phone.")
                        Point(title: "Nothing waits on disk.", text: "Mail is passed on, then forgotten.")
                    }
                    .font(.subheadline)

                    VStack(spacing: 8) {
                        if DCDevice.current.isSupported {
                            Button("Try 3 aliases for free") { Task { await model.claimFree() } }
                                .buttonStyle(.mono)
                                .disabled(model.busy)
                        }
                        BuyCreditsView(note: "Pay once through Apple. Create up to 20 aliases a day. Apple knows who paid. We only see the purchase.")
                        NavigationLink { RedeemView() } label: { Text("Redeem a voucher") }
                            .buttonStyle(.monoOutline)
                        NavigationLink { JoinView() } label: { Text("Use my account from another device") }
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .padding(.top, 4)
                    }
                    .padding(.top, 22)
                }
                .padding(.horizontal, 24)
                .padding(.vertical, 12)
                .frame(maxWidth: 560)
                .frame(maxWidth: .infinity)
            }
            .scrollBounceBehavior(.basedOnSize)
        }
    }
}

/// One line as the website writes it: the point in bold, the rest dimmed.
private struct Point: View {
    var title: LocalizedStringKey
    var text: LocalizedStringKey

    var body: some View {
        Text("\(Text(title).foregroundStyle(.primary).fontWeight(.semibold)) \(Text(text))")
            .foregroundStyle(.secondary)
    }
}
