import StoreKit
import SwiftUI

/// Credits bought through Apple, as an option next to vouchers. The purchase goes to Apple; the server gets the
/// transaction exactly as Apple signed it (`redeem-apple`) and checks the signature itself. The transaction is
/// finished with Apple only once the server has counted it, so nothing paid gets lost: an interrupted purchase is
/// sent again at the next launch.
///
/// No account token goes along: Apple knows who paid, the server only sees that a package was paid.
@MainActor
@Observable
final class Store {
    static let shared = Store()

    private(set) var products: [Product] = []
    private(set) var buying: Product.ID?
    /// Set while Apple waits for approval (Ask to Buy, a bank check).
    var pending = false

    private var listening = false
    private static var ids: [String] {
        let bundle = Bundle.main.bundleIdentifier ?? "de.mailcover.app"
        return [bundle + ".aliases100", bundle + ".aliases500", pullID]
    }
    /// One year of pull with 20 pull aliases: a non-renewing subscription, the server adds the year like a voucher.
    static var pullID: String { (Bundle.main.bundleIdentifier ?? "de.mailcover.app") + ".pull1y" }

    var credits: [Product] { products.filter { $0.id != Self.pullID } }
    var pull: Product? { products.first { $0.id == Self.pullID } }

    /// Loads the products and starts handing over purchases that are not counted yet.
    func start(_ model: AppModel) async {
        if !listening {
            listening = true
            Task { for await update in StoreKit.Transaction.updates { await deliver(update, model) } }
        }
        for await unfinished in StoreKit.Transaction.unfinished { await deliver(unfinished, model) }
        if products.isEmpty, let loaded = try? await Product.products(for: Self.ids) {
            products = loaded.sorted { $0.price < $1.price }
        }
    }

    func buy(_ product: Product, _ model: AppModel) async {
        buying = product.id
        defer { buying = nil }
        do {
            switch try await product.purchase() {
            case .success(let result): await deliver(result, model)
            case .pending: pending = true
            default: break
            }
        } catch {
            model.report(error)
        }
    }

    /// Sends a purchase to the server and finishes it with Apple once it counts (or can never count).
    private func deliver(_ result: VerificationResult<StoreKit.Transaction>, _ model: AppModel) async {
        guard case .verified(let transaction) = result else { return }
        do {
            _ = try await Server.run("redeem-apple \(result.jwsRepresentation)")
            await transaction.finish()
            pending = false
            await model.refresh()
        } catch let refusal as Server.Refusal {
            if Self.final(refusal.message) { await transaction.finish() }
            model.problem = refusal.errorDescription
        } catch is CancellationError {
            // The purchase stays open and is sent again at the next launch.
        } catch {
            // Offline or the server is busy: the purchase stays open and is sent again later.
            model.problem = "Your purchase is safe and will be added as soon as mailcover can be reached. (\(error.localizedDescription))"
        }
    }

    /// A server rollback can temporarily make a new product unknown. Keep it pending.
    nonisolated static func final(_ message: String) -> Bool {
        ["this purchase was already redeemed", "not a valid App Store purchase",
         "this purchase was refunded", "this purchase is too old", "test purchases are not accepted"]
            .contains { message.hasPrefix($0) }
    }
}

/// The two packages as buttons, with Apple's price for the store the person is in.
struct BuyCreditsView: View {
    @Environment(AppModel.self) private var model
    @State private var store = Store.shared
    var note: LocalizedStringKey?

    var body: some View {
        VStack(spacing: 8) {
            #if DEBUG
            if model.demo && store.credits.isEmpty {
                // Screenshots: the buttons as the App Store shows them, without StoreKit
                ForEach([("100 Email Aliases", "€7.49"), ("500 Email Aliases", "€14.99")], id: \.0) { name, price in
                    Button {} label: {
                        HStack { Text(name); Spacer(); Text(price) }
                    }
                    .buttonStyle(.mono)
                }
            }
            #endif
            ForEach(store.credits) { product in
                Button {
                    Task { await store.buy(product, model) }
                } label: {
                    HStack {
                        Text(product.displayName)
                        Spacer()
                        if store.buying == product.id {
                            ProgressView().tint(Color(.systemBackground))
                        } else {
                            Text(product.displayPrice).monospacedDigit()
                        }
                    }
                }
                .buttonStyle(.mono)
                .disabled(store.buying != nil)
            }
            if let note, !store.credits.isEmpty || model.demo {
                Text(note)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.bottom, 4)
            }
            if store.pending {
                Text("Waiting for approval. The aliases are added as soon as Apple confirms.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

/// One year of pull through Apple, with Apple's price for the store the person is in.
struct BuyPullButton: View {
    @Environment(AppModel.self) private var model
    @State private var store = Store.shared
    var title: LocalizedStringKey = "Get Pull for a year"

    var body: some View {
        VStack(spacing: 8) {
            if let product = store.pull {
                Button {
                    Task { await store.buy(product, model) }
                } label: {
                    HStack {
                        Text(title)
                        Spacer()
                        if store.buying == product.id {
                            ProgressView().tint(Color(.systemBackground))
                        } else {
                            Text(product.displayPrice).monospacedDigit()
                        }
                    }
                }
                .buttonStyle(.mono)
                .disabled(store.buying != nil)
            } else if model.demo {
                Button {} label: { HStack { Text(title); Spacer(); Text("€34.99") } }.buttonStyle(.mono)
            }
            if store.pending {
                Text("Waiting for approval. Pull starts as soon as Apple confirms.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
    }
}
