import SwiftUI

/// No account for this phone's key yet: buy aliases, redeem a voucher, or join an account from another device.
/// Laid out like mailcover.de: a small name, one big line, the moving alias, then the two ways in.
struct WelcomeView: View {
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    Text("mailcover").font(.headline)
                    Text("Email aliases we know nothing about.")
                        .font(.system(size: 34, weight: .semibold))
                        .tracking(-0.6)
                        .padding(.top, 32)
                    Text("One address per shop. Mail lands in your inbox. Delete it when it gets annoying.")
                        .foregroundStyle(.secondary)
                        .padding(.top, 8)

                    HeroView().padding(.vertical, 44)

                    VStack(alignment: .leading, spacing: 10) {
                        Point(title: "Your key is your account.", text: "This phone makes its own. No email, no password.")
                        Point(title: "We keep no list.", text: "Your aliases are listed only here, on this phone.")
                        Point(title: "Nothing waits on disk.", text: "Mail is passed on as it arrives, then forgotten.")
                    }

                    VStack(spacing: 12) {
                        BuyCreditsView(note: "Paid once, through Apple. Apple knows who paid; we only learn that a package was paid.")
                        NavigationLink { RedeemView() } label: {
                            Text("Redeem a voucher").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.glass)
                        .controlSize(.large)
                        NavigationLink { JoinView() } label: {
                            Text("Use my account from another device").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.glass)
                        .controlSize(.large)
                    }
                    .padding(.top, 40)
                }
                .padding(.horizontal, 24)
                .padding(.vertical, 40)
                .frame(maxWidth: 560)
                .frame(maxWidth: .infinity)
            }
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
